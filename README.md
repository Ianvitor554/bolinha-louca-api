# BOLINHA LOUCA API

Cloudflare Worker em TypeScript para o projeto Supabase **BOLINHA LOUCA**, na região São Paulo (`sa-east-1`). O Worker recebe as chamadas do Godot e usa o Supabase Auth, as políticas RLS e as funções SQL auditadas. O caminho público inicial é `GET /health`.

## Arquivos

- [src/index.ts](src/index.ts) define a API e autoriza cada operação.
- [src/supabase.ts](src/supabase.ts) verifica a sessão no Auth e acessa o PostgREST.
- [src/billing.ts](src/billing.ts) verifica compras e estornos no Google Play Developer API.
- [src/security.ts](src/security.ts) e [src/validation.ts](src/validation.ts) tratam limites, CORS, assinaturas e entradas.
- [Migração Supabase](supabase/migrations/20261208000100_initial.sql) é a cópia da migração já auditada. A suíte SQL usa essa mesma cópia.

## Preparar o ambiente

Use Node.js 24 ou posterior. Os comandos abaixo instalam dependências, conferem a tipagem, executam os testes e empacotam o Worker sem publicar.

```sh
npm ci
npm run typecheck
npm test
npm run test:sql
npm run build
```

Para testar a saúde em localhost, execute `npm run dev`. Em outro terminal, consulte a URL mostrada pelo Wrangler, normalmente `http://127.0.0.1:8787/health`. A saúde verifica se o Worker responde mesmo sem credenciais. A integração com Auth e o banco deve ser validada com contas controladas em homologação.

### Supabase e Cloudflare

1. Confira o projeto e a região no Dashboard do Supabase. Abra a migração num banco de homologação. Se as tabelas já existirem, compare a estrutura e as funções implantadas com o arquivo antes de alterar o banco. A migração inicial é transacional.
2. Em Authentication, habilite cadastro por e-mail e a confirmação de e-mail, configure o envio real de mensagens e defina as URLs permitidas para confirmação e recuperação. Aplique os limites do Auth conforme a sua operação.
3. Configure `SUPABASE_URL` como variável de texto no painel do Worker, com a origem HTTPS do projeto `*.supabase.co`. O Worker valida a origem e rejeita redirecionamentos. A região é a do próprio projeto Supabase.
4. No painel, deixe `ALLOWED_ORIGINS` vazio para uso exclusivamente nativo. Para um cliente web, informe as origens HTTPS exatas, separadas por vírgula. `keep_vars: true` preserva as variáveis gerenciadas no painel e o arquivo versionado não declara valores concorrentes. Para testes locais, configure as variáveis em `.dev.vars`. Godot nativo pode chamar a API sem cabeçalho `Origin`. CORS é uma restrição de navegador. O JWT e os controles do servidor continuam obrigatórios. [Configuração do Wrangler](https://developers.cloudflare.com/workers/wrangler/configuration/) · [Chaves da API Supabase](https://supabase.com/docs/guides/getting-started/api-keys)
5. Configure os valores abaixo como Secrets do Worker. Use o Dashboard ou `npx wrangler secret put NOME_DO_SECRET` no ambiente correto. Configure os segredos antes de disponibilizar rotas de produção. O Wrangler pode criar uma versão de configuração ao alterar um Secret em um Worker já existente.

| Binding | Uso |
| --- | --- |
| `SUPABASE_PUBLISHABLE_KEY` | Chave publicável usada nas chamadas Auth e nas leituras com JWT. |
| `SUPABASE_SECRET_KEY` | Chave `sb_secret_…` enviada somente no cabeçalho `apikey` das operações privilegiadas. |
| `GOOGLE_PLAY_SERVICE_ACCOUNT_JSON` | JSON da conta de serviço com acesso apenas ao app e às operações Google Play necessárias. Configure para habilitar compras e conciliação. |
| `REWARD_SIGNING_SECRET` | Chave HMAC independente, de 32 a 64 bytes aleatórios codificados em base64url, compartilhada com o emissor confiável de recompensas. |
| `SKIN_ELIGIBILITY_SECRET` | Outra chave HMAC independente para skins com requisitos avaliados. |
| `OPS_TOKEN` | Token aleatório opaco em base64url, de 43 a 86 caracteres, para operações internas de diagnóstico e conciliação de estornos. |

Para desenvolvimento, o Wrangler aceita valores de um `.dev.vars` local. O Git ignora esse arquivo, artefatos de build e chaves. As credenciais administrativas ficam só no servidor. O APK recebe somente as credenciais de sessão do próprio jogador.

Depois de configurar e testar a homologação, o comando manual de publicação é:

```sh
npx wrangler deploy
```

## Rotas

As rotas do jogador exigem `Authorization: Bearer <access_token>`. O Worker valida o JWT para o projeto Supabase configurado e resolve o UUID a partir da resposta do Auth. As leituras do jogador repassam seu JWT para a RLS. As mutações usam funções SQL restritas, com o proprietário determinado pelo Worker. Use `Content-Type: application/json` em requisições com corpo.

| Método e caminho | Contrato |
| --- | --- |
| `GET /health` | `200 {"status":"ok"}`, sem acesso aos provedores. |
| `POST /v1/account/register` | `{email,password}`. Retorna 202 e usa a confirmação real do Supabase. |
| `POST /v1/account/login` | `{email,password}`. Retorna `access_token`, `refresh_token`, `expires_in`, `token_type` e `user` verificado. |
| `POST /v1/account/refresh` | `{refresh_token}`. Use o novo par retornado pelo Supabase. |
| `POST /v1/account/password/forgot` | `{email}`. Inicia o fluxo de recuperação por e-mail do Supabase. A página de conclusão deve ser configurada nesse serviço. |
| `POST /v1/account/logout` | Revoga a renovação da sessão atual e responde 204. Descarte os tokens no cliente. |
| `GET /v1/account/session` | Identidade verificada em `{user}`. |
| `GET /v1/account/profile` | Perfil do jogador obtido por RLS em `{profile}`. |
| `GET /v1/account/save` | `{version,save}`. O primeiro retorno é `{version:0,save:""}`. |
| `PUT /v1/account/save` | `{version,save}`, com `save` como uma string JSON. Responde 200 com a versão ou 409 com `{error:"save_conflict",version}`. |
| `GET /v1/account/recovery` | Perfil, carteira, skins, recordes e snapshot na mesma resposta. A carteira e as skins oficiais vêm de tabelas separadas do backup. |
| `POST /v1/skins/purchase` | `{skin_id}` ou `{skin_id,eligibility:{timestamp,signature}}`. O preço vem da migração. Retorna `purchased` ou `already_owned` no campo `state`. |
| `GET /v1/billing/wallet` | Cristais conquistados, comprados e disponíveis, dívida, revisão e total líquido cumulativo das compras. |
| `POST /v1/billing/installation` | `{installation_id}`. O identificador privado de 32 caracteres hex é provado pelo cliente autenticado. O Worker envia seu SHA-256 ao SQL; o vínculo é único. |
| `POST /v1/billing/verify` | `{installation_id,product,token}`. Verifica o pedido diretamente no Google Play. Retorna `{state,revision,total}`. |

Erros retornam códigos estáveis e um `X-Request-Id`. Os logs registram erros operacionais com identificador, rota fixa, código HTTP e duração. Cabeçalhos, IPs, e-mail, URL original, conteúdos de save e mensagens brutas dos provedores ficam fora dos logs da aplicação. O limite de save é de 256 KiB em UTF-8. Os limites do Cloudflare atuam por localidade. A unicidade financeira depende das restrições e transações do PostgreSQL.

### Diagnóstico protegido do Supabase

`GET /v1/internal/diagnostics/supabase` exige `Authorization: Bearer <OPS_TOKEN>` e aceita chamadas de servidor, sem `Origin`. Retorna 200 com `{"status":"ok","auth":"ok","data_api":"ok"}` se o Supabase Auth aceitar a chave publicável em `/auth/v1/health` e a Data API aceitar a chave secreta em `/rest/v1/`. Uma falha em qualquer sonda retorna 503 e indica o componente indisponível. As duas sondas usam GET, descartam os corpos e não leem tabelas de jogadores. A consulta à Data API é autenticada no contexto do servidor e verifica o endpoint de metadados. Um teste de sessão de jogador ou de acesso via RLS é separado. [Diagnóstico com chaves Supabase](https://supabase.com/docs/guides/getting-started/api-keys)

No PowerShell 7.2 ou mais recente, execute `pwsh -NoProfile -File ./scripts/Test-SupabaseDiagnostics.ps1` na raiz do repositório. Informe apenas o valor do Secret no prompt oculto, sem colar o prefixo `Bearer`. O script verifica o formato localmente, consulta por HTTPS e retorna apenas o status e o identificador da requisição. O Secret precisa ter de 43 a 86 caracteres do alfabeto base64url, sem espaços, aspas ou `=`. O valor é comparado com distinção entre maiúsculas e minúsculas, e os espaços permitidos pelo formato HTTP separam apenas o esquema `Bearer` da credencial. [RFC 6750](https://www.rfc-editor.org/rfc/rfc6750#section-2.1)

Após publicar a revisão, filtre os logs por `operator_auth_failed` e pelo `X-Request-Id` para interpretar uma falha de autenticação:

| Resposta | Motivo interno | Correção |
| --- | --- | --- |
| `403 not_authorized` | `authorization_missing` | Confirme que o cliente enviou o cabeçalho `Authorization`. |
| `403 not_authorized` | `authorization_malformed` | Use o script ou o formato `Bearer <token>` e remova caracteres extras. |
| `403 not_authorized` | `token_mismatch` | Use o valor exato do Secret da versão ativa do Worker. |
| `503 operations_unavailable` | `binding_missing` ou `binding_invalid` | Confira o nome e o formato de `OPS_TOKEN` na versão ativa. |
| `503 degraded` | Evento `supabase_probes` | O operador foi autenticado. Confira qual sonda Supabase falhou. |

Publique o código a partir da raiz com `npx wrangler deploy --keep-vars` após autenticar o Wrangler e confirmar o momento da implantação. O Cloudflare disponibiliza os nomes dos Secrets, sem mostrar os valores. Se o valor antigo foi perdido e uma troca foi aprovada, `npx wrangler versions secret put OPS_TOKEN --name bolinha-louca-api` prepara uma versão inativa. Use o novo valor após promover a versão e tenha em conta que a mesma credencial protege a conciliação de estornos. [Secrets do Workers](https://developers.cloudflare.com/workers/configuration/secrets/)

No painel do Worker, procure o evento `supabase_probes` em Observability → Logs e use o cabeçalho `X-Request-Id` para localizar a chamada. O evento registra a categoria e o HTTP de cada sonda. Um código `null` indica que a sonda ficou sem resposta HTTP. O log preserva apenas metadados de diagnóstico com categorias de valor fixo.

| Categoria | Como interpretar |
| --- | --- |
| `configuration` | Consulte `reason` se uma URL ou chave estiver ausente ou com formato inválido. HTTP 404, 405, 406 ou 415 indica que a rota ou a negociação da resposta foi recusada. |
| `authentication` | HTTP 401 ou 403. Compare a URL e as duas chaves modernas com o mesmo projeto no painel Supabase. |
| `dns`, `tls` | A falha de resolução, certificado ou negociação foi identificada pelo runtime ou por um código conhecido do provedor. |
| `timeout`, `transport` | A requisição excedeu o prazo ou o runtime não expôs a causa de rede. |
| `redirect` | O destino respondeu com redirecionamento. Use a origem HTTPS do projeto Supabase diretamente. |
| `rate_limited`, `service_unavailable`, `http_error` | Confira o código HTTP e a disponibilidade do projeto no Supabase. |

Confirme a referência e a região na ficha do projeto no Supabase. Um teste HTTPS sem chave pode retornar 401 mesmo com DNS e TLS funcionando. Esse teste verifica o acesso ao endereço, e o diagnóstico autenticado verifica se cada chave foi aceita. [Consulta oficial de projeto](https://supabase.com/docs/reference/api/v1-get-project) · [Regiões do Supabase](https://supabase.com/docs/guides/platform/regions)

### Recompensas e requisitos verificados

`POST /v1/internal/rewards/crystals` recebe eventos emitidos por um serviço confiável. O emissor deve validar o fato original, como a assinatura AdMob SSV, o ticket, o destino e o intervalo do anúncio no backend de recompensas existente. Para um prêmio de gameplay, o emissor precisa de evidência própria.

- Corpo exato em UTF-8 com `{user_id,source,event_ref,amount}`. O UUID é escolhido pelo emissor após o vínculo autorizado. O Godot não recebe a chave do emissor.
- `X-Reward-Timestamp` contém segundos Unix em texto. `X-Reward-Signature` contém HMAC-SHA-256 em hex minúsculo de `timestamp + "." + corpo_exato`. A janela aceita até cinco minutos de idade e 30 segundos de diferença futura.
- `event_ref` é o identificador canônico e estável do prêmio. Uma nova tentativa deve repetir o mesmo evento. O PostgreSQL deduplica de forma atômica, inclusive pela referência global da AdMob. A rota não é o callback público da AdMob.

As skins comuns vendidas sem pré-requisito usam as regras e preços existentes. Para as demais skins vendáveis, `eligibility` precisa de uma prova HMAC-SHA-256 em hex minúsculo, com a chave exclusiva de elegibilidade. A mensagem é `BL-SKIN-1.<timestamp>.<uuid>.<skin_id>` em UTF-8. Um emissor confiável assina só após validar os requisitos e tem a mesma janela temporal. Os dados de progresso enviados pelo cliente não geram essa prova. Lola, Galáctica e as coleções restritas continuam com seus desbloqueios próprios.

### Google Play Billing

O Worker fixa `com.bolinhalouca.game` e os SKUs `coins_500`, `coins_1500`, `coins_3500` e `coins_7500`. O checkout do Android precisa enviar `obfuscatedAccountId = SHA256(installation_id)`, como o bridge atual. O Worker valida o ID recebido do Google, o estado, a quantidade unitária e o consumo. Uma compra elegível é registrada no banco antes do consumo. Uma compra pendente, cancelada, incompatível ou consumida sem recibo conhecido não gera crédito.

Se retornar `processing`, repita a verificação com o mesmo token. O cliente deve conservar a referência da compra enquanto houver reconciliação. O Worker guarda o digest no banco e não guarda o token original em texto. Uma nova chamada recupera a compra se o Google já tiver consumido e o banco ainda estiver pendente de marcação.

`POST /v1/internal/billing/refunds` usa `Authorization: Bearer <OPS_TOKEN>` e corpo `{}` ou `{start_time_ms,page_token}`. A chamada consulta a lista de estornos do Google e retorna `{processed,nextPageToken}`. Envie a continuação enquanto existir. Um processo confiável deve fazer essa conciliação periodicamente com janelas sobrepostas. A função SQL é idempotente e preserva reversões que chegam antes da compra. [Google Play purchases.products](https://developers.google.com/android-publisher/api-ref/rest/v3/purchases.products) · [Voided purchases](https://developers.google.com/android-publisher/api-ref/rest/v3/purchases.voidedpurchases/list)

## Compatibilidade auditada e ativação

O Node/SQLite existente e o Worker têm os mesmos quatro SKUs e a mesma estrutura do save versionado. O Godot atual valida um bearer opaco de 43 caracteres e um ID local hexadecimal de 32 caracteres. **Trocar somente a URL no Godot não ativa este Worker.** A integração deve passar a aceitar o JWT e a renovação do Supabase, preservar o nome do arquivo de save sob a identidade legada já verificada e tratar conflitos 409. Antes de devolver a carteira oficial no jogo, separe o estado financeiro do snapshot legado e use os totais autenticados. O save permanece byte a byte para que o hash do Godot continue estável.

O saldo antigo não registra a origem de cada cristal remanescente. Antes de mudar a autoridade financeira, reconcilie os pedidos consumidos, reembolsos, revisões e o saldo inicial usando os registros verificados. Mantenha um único escritor para a carteira durante o corte para evitar recreditar no Worker uma compra já liquidada pelo Node. As credenciais e a entrega dos presentes privados ficam fora deste repositório.

Os testes locais exercitam TypeScript, isolamento de identidade, validação do snapshot, bloqueio de recompensa sem assinatura, compras e estornos com respostas de teste dos provedores e o PostgreSQL/RLS em banco descartável. Valide login real, sincronização entre duas contas de teste, consumo e reembolso pelo ambiente de licença do Google Play antes de disponibilizar a integração. A compilação de auditoria do Wrangler usa `--dry-run`.
