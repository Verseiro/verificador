# Formato público do registro

Complementa a especificação (itens 3, 4 e 13) com o que ela deixa em aberto: o conteúdo de `dados` em cada evento.
Quem quiser escrever o próprio verificador precisa só deste arquivo e da especificação.

## Leitura

- `GET /registro?desde=<seq>&limite=<1..1000>` devolve `{ "linhas": [...], "proximo": <seq ou null> }`, em ordem de `seq`, começando em `desde` (inclusive).
- `GET /registro/cabeca` devolve `{ "seq", "hash", "criado_em" }` da última linha.
- Cada linha: `{ seq, tipo, criado_em, dados, hash_anterior, hash }`. `criado_em` é UTC com segundos (`2026-12-21T23:00:00Z`) e nunca anda para trás.

## Eventos (`tipo` e campos de `dados`)

| tipo | campos |
|---|---|
| `precos_do_dia` | `data`, `cartas`, `ok`, `em_revisao`, `sem_preco`, `ptax` (`EUR` e `USD`, cada um com `venda` em texto e `data`), `precos_hash` (SHA-256 do JSON canônico de `GET /catalogo/precos/<data>`) |
| `publicacao_tabela` | `pacote_id`, `versao`, `tabela_hash`, `vale_desde` (UTC), `precos_de`, `tabela` (a tabela inteira, no formato do item 3.4), `inaugural: true` só na primeira do pacote; no protocolo 2, também `recompra_bps` (regra 15) |
| `compromisso_semente` | `jogador`, `par` (1, 2, 3...), `server_seed_hash` |
| `ativacao_semente` | `jogador`, `par`, `server_seed_hash`, `client_seed` |
| `abertura` | `abertura` (id), `jogador`, `par`, `server_seed_hash`, `client_seed`, `nonce`, `pacote_id`, `versao`, `tabela_hash`, `carta`, `valor_centavos`, `preco_centavos`; nas aberturas de demonstração, também `forcada: true` e `carta_sorteada` |
| `revelacao_semente` | `jogador`, `par`, `server_seed` (hex), `server_seed_hash`, `client_seed`, `aberturas` (quantas o par teve) |
| `recompra` | `jogador`, `abertura` (id), `abertura_seq`, `carta`, `valor_centavos`, `precos_de`, `percentual_bps`, `pago_centavos` (`valor × bps / 10000`, arredondado para baixo) |
| `credito_teste` | `jogador`, `valor_centavos` |
| `ajuste` | `jogador`, `valor_centavos` (com sinal), `motivo` |

## Regras que o registro tem de obedecer

1. `seq` começa em 1 e sobe de 1 em 1; `hash_anterior` é o `hash` da linha anterior (64 zeros na primeira).
2. Compromisso antes da escolha do jogador: a linha `compromisso_semente` de um par vem ANTES da `ativacao_semente` dele, que é quando a `client_seed` aparece. Assim a casa não escolhe a semente dela já sabendo a do jogador.
   Um jogador nunca repete a própria `client_seed`: a semente do par seguinte já nasceu com a casa conhecendo as anteriores.
3. Um par por vez: a ativação do par `n+1` só vem depois da revelação do par `n`. Os pares de um jogador são 1, 2, 3...
4. Aberturas de um par: vêm depois da ativação e antes da revelação, com o mesmo `server_seed_hash` e a mesma `client_seed`; os nonces são 0, 1, 2... sem buraco nem repetição, no máximo 1.000. Na revelação, `aberturas` é igual à quantidade de linhas `abertura` do par. Buraco significa resultado escondido.
5. Tabela: `versao` sobe de 1 em 1 por pacote; `SHA-256(canônico(tabela)) = tabela_hash`; `vale_desde` é um meio-dia de São Paulo (15:00Z) pelo menos 5h30 depois da publicação. Exceção: a `inaugural`, versão 1, vale na hora e só é aceita antes de qualquer `compromisso_semente`.
6. Cada abertura usa a tabela em vigor no `criado_em` dela: a de maior `vale_desde` que não passou. `valor_centavos` e `preco_centavos` são os da tabela.
7. Abertura `forcada`: a carta mostrada foi escolhida pela demonstração. Ela não conta como sorteio; o que se confere é `carta_sorteada`.
8. Uma abertura é vendida de volta no máximo uma vez, pelo próprio jogador, e a carta é a da abertura.
9. Saldo: créditos + recompras + ajustes − compras nunca fica negativo para nenhum jogador.
10. Tabela nova pede par novo: para toda `abertura`, a `ativacao_semente` do par dela tem `seq` MAIOR que o da `publicacao_tabela` que ela usa. O `tabela_hash` entra na mensagem do HMAC e a casa conhece as sementes em uso; sem esta regra, ela poderia testar variações mínimas da tabela antes de publicar, até achar um hash ruim para um jogador. Com ela, a semente do jogador só nasce depois de a tabela estar publicada. Na prática, o servidor recusa a compra até o jogador trocar de semente, e o jogo troca sozinho quando sai tabela nova.

Uma abertura só pode ser recalculada depois da `revelacao_semente` do par dela. Antes disso o estado certo é "aguardando revelação", não erro.

Nenhuma corrente de hashes, sozinha, acusa quem reescreve o registro inteiro do ponto adulterado até o fim, nem quem corta linhas do fim. Para isso serve a âncora: um par `seq:hash` guardado fora daqui, que o verificador compara.

# Protocolo 2

Começa a valer na linha `protocolo` do registro. O que veio antes dela continua sendo conferido só pelas regras 1 a 10 como estão acima.
Da linha `protocolo` em diante valem também as regras abaixo, e as regras 4, 6, 9 e 10 mudam onde está dito.
"Referência" é o instante contra o qual se medem os prazos: a hora atual, quando o registro acabou de ser baixado do servidor; a hora da última linha, quando ele vem de um arquivo.

## Eventos novos

| tipo | campos |
|---|---|
| `protocolo` | `versao: 2`, `chave_publica` (Ed25519, 32 bytes em hex), `prazo_desfecho_s: 900`, `prazo_revelacao_dias: 7`, `freio_bps: 500`, `ancora: "opentimestamps"`, `ancora_max_h: 30`, `recompra: "valor_centavos x percentual_bps / 10000, arredondado para baixo ao centavo"` |
| `verificador_publicado` | `arquivo` (texto), `sha256`, `bytes` |
| `pedido` | `pedido` (id), `jogador`, `par`, `server_seed_hash`, `client_seed`, `nonce`, `pacote_id`, `versao`, `tabela_hash`, `preco_centavos`, `chave_idempotencia`; numa demonstração, também `forcar` (texto) |
| `estorno` | `pedido` (id), `pedido_seq`, `jogador`, `valor_centavos`, `motivo` (`"semente_ilegivel"`) |
| `par_perdido` | `jogador`, `par`, `server_seed_hash`, `client_seed`, `aberturas` (quantas o par teve), `motivo` (`"semente_ilegivel"`) |
| `conferencia_tabela` | `pacote_id`, `versao`, `tabela_hash`, `resultado` (`"entra"` ou `"freada"`), `motivo` (`"dentro_do_limite"`, `"ev_fora_do_limite"` ou `"sem_leitura"`), `ev_alvo_bps`, `ev_bps` (inteiro ou `null`), `precos` (objeto `card_id` -> centavos), `sem_leitura` (lista de `card_id`), `ptax` (como em `precos_do_dia`, ou `null`) |
| `ancora_diaria` | `dia` (AAAA-MM-DD, São Paulo), `ate_seq`, `ate_hash`, `prova` (arquivo `.ots` em base64) |
| `ancora_confirmada` | `dia`, `ancora_seq`, `altura` (bloco do Bitcoin), `cabecalho` (80 bytes do bloco, em hex), `prova` (arquivo `.ots` em base64) |

Campos a mais em eventos antigos: `abertura` ganha `pedido` (id) e `pedido_seq`; `recompra` ganha `arredondamento: "para_baixo"`; `revelacao_semente` ganha `motivo: "prazo"` quando foi o prazo que revelou.

`protocolo` pode aparecer de novo (troca de chave). Os valores das regras são exatamente os da tabela: linha `protocolo` com `versao: 2` e outro valor é erro da regra "protocolo". Só `chave_publica` varia.

## Regras novas

11. **Pedido antes do sorteio.** Toda `abertura` cita em `pedido`/`pedido_seq` um `pedido` anterior a ela, ainda sem desfecho, e repete dele, igual: `jogador`, `par`, `server_seed_hash`, `client_seed`, `nonce`, `pacote_id`, `versao`, `tabela_hash`, `preco_centavos`. `forcada` só existe se o pedido tem `forcar`, e vice-versa.
    - Todo `pedido` termina em UM desfecho: uma `abertura` ou um `estorno` (que devolve exatamente `preco_centavos` ao mesmo jogador). Pedido sem desfecho mais de `prazo_desfecho_s` antes da referência é erro: a casa aceitou a compra, viu que carta sairia e se calou. Dentro do prazo, está "em aberto" (nem erro, nem aviso). Desfecho atrasado não é erro.
    - Um jogador tem no máximo um pedido em aberto por vez. O mesmo jogador não repete `chave_idempotencia`.
    - O sorteio depende só de coisas já registradas, então a casa sempre consegue fazê-lo, a não ser que tenha perdido a semente. Por isso, se o par de um pedido estornado for revelado depois, o estorno é erro: a casa recusou um sorteio que podia fazer. O verificador refaz a conta e diz que carta teria saído.
    - A `revelacao_semente` de um par só vem quando ele não tem pedido em aberto. O mesmo vale para `par_perdido`.
    - O `estorno` é seguido, na linha imediatamente seguinte, do `par_perdido` do mesmo par: a semente que não serviu para este pedido não serve para mais nada. Estorno sem isso é erro (estorno na última linha do registro ainda não é: a linha seguinte pode estar chegando).
3. (muda) O par `n` termina com a `revelacao_semente` ou com o `par_perdido` dele; só então o par `n+1` pode ser ativado. Depois de terminado, o par não tem mais pedido, abertura nem outro fim. `revelacao_semente` de um par declarado perdido é erro da regra 11: a casa disse que não tinha a semente e tinha (se houve estorno, o verificador diz que carta teria saído).
4. (muda) A sequência 0, 1, 2... sem buraco vale para os `nonce` dos `pedido` do par; o limite de 1.000 também. Um par que começou antes do `protocolo` continua a contagem de onde estava. Na revelação, `aberturas` continua sendo a quantidade de linhas `abertura` do par.
6. (muda) A tabela em vigor é a do `criado_em` do PEDIDO, e só contam as tabelas que podem valer (regra 14).
9. (muda) O dinheiro sai no `pedido`, não na `abertura`; o `estorno` devolve. Abertura sem pedido (anterior ao protocolo) continua descontando.
10. (muda) O par do pedido tem de ter sido ativado depois da publicação da tabela usada E depois da última `conferencia_tabela` daquele pacote anterior ao pedido. A decisão de deixar a tabela entrar também não pode ser tomada já sabendo a semente do jogador.
12. **Âncora diária.** `ate_seq` é menor que o `seq` da própria linha e não menor que o da âncora anterior; `ate_hash` é o `hash` da linha `ate_seq`; no máximo uma por `dia`.
    - `prova` é um arquivo OpenTimestamps padrão cujo resumo (SHA-256) é `ate_hash`. Como `hash` é o SHA-256 do JSON canônico da linha sem o campo `hash`, quem gravar esse texto num arquivo pode conferir com o programa oficial `ots verify`.
    - A prova da `ancora_diaria` tem de ter pelo menos um atestado pendente ou do Bitcoin. A prova da `ancora_confirmada` cita uma `ancora_diaria` anterior de mesmo `dia`, parte do mesmo `ate_hash` e chega a um atestado do Bitcoin na `altura` dada. O resumo que chega ao atestado é a raiz de Merkle do `cabecalho` (bytes 36 a 67, na ordem em que estão).
    - O `cabecalho` tem de provar trabalho: SHA-256 duplo dele, lido como inteiro little-endian, é menor ou igual ao alvo dos bits (bytes 72 a 75, little-endian, formato compacto) e menor que 2^180. A rede hoje exige perto de 2^178; forjar um bloco assim custa como minerar um.
    - A hora do bloco (bytes 68 a 71, little-endian) não pode ser mais de 2 horas anterior ao `criado_em` da `ancora_diaria`, nem mais de 7 dias posterior. Isso pega quem reescreve o passado e carimba de novo.
    - Âncora ainda pendente é estado normal; pendente há mais de 7 dias da referência é erro.
    - Nenhum `pedido` é aceito enquanto houver linha não coberta por âncora há mais de `ancora_max_h` horas: a linha seguinte ao `ate_seq` da última âncora (ou, sem âncora nenhuma, a primeira linha `protocolo`) tem de ter no máximo 30 horas no `criado_em` do pedido.
13. **Prazo de revelação.** O último uso de um par ativo é o maior `criado_em` entre a ativação dele, os pedidos dele e a primeira linha `protocolo`. Passados `prazo_revelacao_dias` + 1 dia de tolerância do último uso, em relação à referência, sem `revelacao_semente`, é erro. Usar o par (pedido) depois desse tempo também é erro. Revelação que veio, mas atrasada, é só aviso.
    - `par_perdido` encerra o prazo, mas não limpa a casa: se o par teve algum pedido ou abertura, é SEMPRE erro desta regra, com a conta de quantas aberturas e quantos estornos ficaram sem prova para sempre. De fora não dá para distinguir semente perdida de sorteio escondido, então perder a semente é falha da casa. Se o par não teve nenhum, é aviso. `aberturas` tem de bater com a contagem, como na revelação. As aberturas de um par perdido ficam "sem prova", não "aguardando revelação".
    O par comprometido e ainda não ativado não entra: ele nunca sorteou nada.
14. **Freio de preço.** Tabela publicada depois do `protocolo`, fora a inaugural, só pode valer se tiver uma `conferencia_tabela` com `resultado: "entra"`, registrada depois da publicação, dentro dos 60 minutos anteriores ao `vale_desde` e antes dele. Sem isso ela é pulada e a anterior continua valendo (tabela sem conferência nenhuma, já passado o `vale_desde`, é aviso).
    - Uma conferência por versão, citando o `tabela_hash` publicado. Tabela publicada antes do `protocolo` não passa por conferência e vale como antes.
    - EV de uma lista de valores: `piso(soma(peso x valor) x 10000 / (soma(peso) x preco_centavos))`, em inteiros. `ev_alvo_bps` é o EV da própria tabela, com os valores publicados nela (aceita-se diferença de 1). `ev_bps` é o EV com os pesos da tabela e os valores de `precos`.
    - `precos` tem exatamente as cartas da tabela. Carta em `sem_leitura` repete o valor da tabela; se mais de um quinto das cartas está em `sem_leitura`, o motivo tem de ser `"sem_leitura"`.
    - `|ev_bps - ev_alvo_bps| <= 500` dá `"entra"`/`"dentro_do_limite"`; acima disso, `"freada"`/`"ev_fora_do_limite"`. Com `"sem_leitura"` o resultado é `"freada"`, `ev_bps` é `null` e `precos`, `sem_leitura` ficam vazios e `ptax` `null`; vale um aviso, porque a casa deixou de medir.
15. **Recompra.** Continua `piso(valor_centavos x percentual_bps / 10000)`. Depois do `protocolo`, a linha diz `arredondamento: "para_baixo"`.
    - O percentual é publicado com a tabela: `publicacao_tabela` traz `recompra_bps` (0 a 10000), ao lado de `tabela` e fora do `tabela_hash`. Ele vale junto com aquela versão: mesmo `vale_desde` e mesmo freio.
    - `percentual_bps` de cada `recompra` é o da tabela em vigor daquele pacote no `criado_em` da própria `recompra`, não no da compra. Se a tabela em vigor foi publicada sem o campo (as primeiras), não há com o que comparar e a linha é aceita.
    - Depois que uma versão do pacote publicou `recompra_bps`, versão nova sem o campo é erro.

## Recibos

A resposta de um pedido traz `recibo`; a do sorteio traz `resultado`. Os dois têm a mesma forma: `{ "linha": <a linha inteira do registro>, "assinatura": <128 hex>, "chave_publica": <64 hex> }`.
A assinatura é Ed25519 sobre o texto UTF-8 `pacotes-de-cartas/v2/linha/<seq>:<hash>`. Como o hash cobre a linha inteira, assinar o hash é assinar o conteúdo.
Forma compacta, para guardar e colar: `seq:hash:assinatura:chave_publica`.

O jogador só recebe a carta depois de já ter o recibo do pedido. Com um recibo na mão, o verificador acusa:
- assinatura que não confere (o recibo não prova nada);
- chave que não está em nenhuma linha `protocolo` do registro: ou o recibo não é da casa, ou o registro foi refeito com outra chave;
- linha `seq` ausente ou com outro hash: a casa assinou uma linha e depois a apagou ou trocou;
- linha de `pedido` sem desfecho, pela regra 11.

# Registro versão 3: segredo do pedido (sorteio v2) e resultado vinculante

Começa na primeira linha `protocolo` com `versao: 3`. Tudo o que vale desde o protocolo 2 continua valendo; muda só o que está aqui.
Não confundir os números: `versao` é a das regras do registro; `"v1"` e `"v2"` são as fórmulas do sorteio.

## Por que

Até a versão 2 a casa conhecia tudo o que decide a carta quando a compra chegava, e podia recusar antes de registrar. Agora falta uma parte: 32 bytes que o aparelho do jogador sorteia a cada compra (`segredo_pedido`) e só entrega depois de ter o recibo assinado. O pedido leva apenas o SHA-256 deles (`compromisso_pedido`).

Depois do recibo, o resultado é **vinculante**: o pedido só termina com a carta que a fórmula define, não importa quando a casa processe. A casa não pode trocar a carta por dinheiro, nem por demora, nem dizendo que o segredo não chegou. Só o jogador cancela, e só enquanto ninguém pode saber a carta: antes de o segredo sair do aparelho e com a semente da casa daquele pedido ainda secreta. Para a casa não inventar um cancelamento, ele exige uma segunda chave que só o aparelho tem (`segredo_cancelamento`), da qual o pedido já leva o SHA-256.

**Uma chave só.** Quem tiver o segredo e a chave de cancelamento da mesma compra escolhe entre a carta e o dinheiro já sabendo a carta. Por isso o aparelho entrega uma das duas, nunca as duas. As duas só existem juntas num lugar, a ficha da compra no IndexedDB, e só até a pessoa abrir, cancelar ou exportar. Decidir é uma transação só: lê a ficha, apaga a chave não escolhida, grava em disco e aí devolve a outra. O navegador faz uma dessas transações por vez, mesmo com várias abas, então a segunda aba já encontra a ficha com uma chave só. Se a gravação falhar ou não responder, não sai chave nenhuma, e o jogo mostra o erro e o que fazer. Sem IndexedDB que confirme a gravação em disco não há compra. Exportar o texto de resgate conta como entregar. O aparelho só dá a compra por cancelada com a linha `estorno` assinada na mão.

## Fórmula v2

```
mensagem_v2 = "v2:" + client_seed + ":" + nonce + ":" + pacote_id + ":" + tabela_hash + ":" + hex(segredo_pedido)
h = HMAC-SHA256(chave = bytes de server_seed, mensagem_v2)
```

Índice sem viés, blocos extras (`mensagem_v2 + ":1"`, `":2"`...) e escolha da carta iguais aos da v1. `compromisso_pedido = SHA-256(os 32 bytes)`, em hex minúsculo. Vetores: `verificador/testes.mjs`, em "vetores do adendo v2".

## Eventos

| tipo | o que muda |
|---|---|
| `protocolo` | `versao: 3`, os mesmos campos e valores da versão 2, mais `sorteio: "v2"` e `resultado: "vinculante"` |
| `pedido` | ganha `protocolo: "v2"`, `compromisso_pedido` (64 hex) e `compromisso_cancelamento` (64 hex, SHA-256 dos 32 bytes de `segredo_cancelamento`) |
| `abertura` | ganha `protocolo: "v2"` e `segredo_pedido` (64 hex) |
| `revelacao_pedido` (novo) | `pedido` (id), `pedido_seq`, `jogador`, `segredo_pedido`. Existe quando o segredo chegou e a carta não pôde sair na hora, ou quando ele veio pela página de resgate; nesse caso traz também `via: "resgate"` e `primeiro_envio_em` (UTC com segundos, ou `null`): quando o aparelho diz ter mandado o segredo pela primeira vez. É declaração do jogador, não prova. No caso normal, o segredo vai direto na `abertura` e esta linha não existe |
| `pedido_recusado` (novo) | `jogador`, `chave_idempotencia`, `pedido` (id do original), `pedido_seq`, `compromisso_pedido` (o novo, recusado), `motivo: "chave_reusada"` |
| `estorno` | `motivo` pode ser também `"cancelado_pelo_jogador"`; nesse caso traz `segredo_cancelamento` (64 hex) |

`pedido` e `abertura` sem o campo `protocolo` são v1. A abertura de um pedido v1 concluída depois da linha `versao: 3` diz `protocolo: "v1"`.

## Regras

16. **Segredo do pedido.**
    - Todo `pedido` depois da linha `versao: 3` é v2. Um `pedido` v2 antes dela é erro. A `abertura` usa a fórmula do pedido dela: um pedido v1 feito antes da linha pode ter a abertura (v1) depois.
    - `abertura` v2: `SHA-256(segredo_pedido)` é o `compromisso_pedido` do pedido, e a carta é a da fórmula v2. O mesmo vale para o segredo de `revelacao_pedido`; se os dois existem, são iguais. No máximo uma `revelacao_pedido` por pedido, com ele em aberto.
    - `compromisso_pedido` não se repete entre os pedidos de um mesmo jogador: segredo reusado já é conhecido da casa. O mesmo vale para `compromisso_cancelamento`, os dois de um pedido são diferentes entre si, e um valor usado num papel não volta no outro.
    - `via` e `primeiro_envio_em` só existem juntos. `primeiro_envio_em`, quando não é `null`, fica entre o `criado_em` do pedido e o da própria linha.
    - `pedido_recusado` cita um `pedido` anterior do mesmo jogador com a mesma `chave_idempotencia` e outro `compromisso_pedido`. No máximo um por pedido original. Não mexe em saldo, nonce nem em nada.
17. **Resultado vinculante.** Um `pedido` v2 termina em `abertura` ou em um destes `estorno`:
    - `"cancelado_pelo_jogador"`: `SHA-256(segredo_cancelamento)` é o `compromisso_cancelamento` do pedido; não existe `revelacao_pedido` dele antes; o par dele não foi revelado antes. Sem qualquer uma dessas condições é erro: a casa trocou a carta por dinheiro. Não é seguido de `par_perdido`; o par continua, o `nonce` fica gasto, e a revelação posterior da semente é normal.
    - `"semente_ilegivel"`: continua como na versão 2, seguido de `par_perdido`, que já é sempre acusado (regra 13).
    - Qualquer outro motivo é erro.
11. (muda, para pedido v2)
    - Sem `revelacao_pedido`, o pedido pode ficar aberto sem limite de tempo: não é erro, mas entra na lista pública de pedidos em aberto, com o tempo de espera. Só com o registro não dá para saber se falta o jogador mandar ou a casa admitir que recebeu.
    - Com `revelacao_pedido`, vale o prazo da versão 2: 900 s depois DELA sem desfecho é erro, porque a casa já sabia a carta. Desfecho atrasado limpa o erro.
    - Quando o par é declarado perdido, ou quando um estorno por `"semente_ilegivel"` é desmentido, a carta que sairia só é conhecida se o segredo estiver no registro ou for informado.
    - No máximo um pedido em aberto por PAR (na versão 2 era por jogador).
    - Enquanto houver pedido em aberto, revelado ou não, a semente daquele par não é revelada: com ela na mão, o jogador saberia a carta antes de decidir se revela.
3. (muda) **Par retido.** Se o par `n` tem um pedido v2 em aberto, o par `n+1` pode ser ativado mesmo sem a revelação do par `n`, para um pedido esquecido não prender a conta. O par `n` fica retido: não recebe pedido novo, e termina (`revelacao_semente` ou `par_perdido`) depois do desfecho do pedido. Pode haver vários pares retidos do mesmo jogador, cada um com o seu pedido.
13. (muda) O prazo de revelação não corre enquanto o par tem pedido v2 em aberto. O último uso do par passa a contar também o `criado_em` do desfecho dos pedidos dele. Par retido tem de ser revelado em até `prazo_desfecho_s` (900 s) depois do desfecho do pedido que o prendia; passado isso, em relação à referência, é erro. Revelação que veio atrasada é aviso.
4. (não muda) O pedido estornado gasta o `nonce`; não há buraco.

## O que o verificador mostra sempre

- Pedidos em aberto: `seq`, jogador, desde quando, há quanto tempo, e se o segredo já está no registro. O mais antigo aparece no resumo.
- Cancelamentos e estornos: `seq`, jogador, valor e motivo.
- Resgates: quantos, e a maior espera entre o `pedido` e a `abertura`. Muitos resgates com espera longa são sinal ruim contra a casa.

O servidor publica a mesma lista em `GET /registro/pendencias`, por comodidade; quem confere não precisa dela.

## Recibo com segredo

A forma compacta aceita um quinto campo: `seq:hash:assinatura:chave_publica:segredo_pedido`. O segredo só serve para um `pedido` v2, e o SHA-256 dele tem de ser o `compromisso_pedido` da linha (senão, o segredo não é deste pedido, e o recibo é julgado sem ele).
Quem cancelou tem a prova equivalente: no quinto campo, `c` seguido dos 64 hex da chave de cancelamento (`seq:hash:assinatura:chave_publica:c<segredo_cancelamento>`), conferida contra o `compromisso_cancelamento` da linha.
Situações do pedido, com recibo e segredo (ou chave de cancelamento) na mão:

- virou `abertura` com a mesma carta: confere;
- em aberto há até `prazo_desfecho_s`: normal;
- em aberto há mais tempo: **devida**. A casa assinou a compra e deve a carta. Não é erro do registro, mas o veredito deixa de ser "Confere", mostra há quanto tempo está assim e manda usar o resgate. Se a semente do par já é conhecida, mostra a carta;
- em aberto há mais tempo, e a prova é a chave de cancelamento: **devolução devida**. Mesmo tratamento da carta devida (veredito deixa de ser "Confere", com o tempo de espera e o caminho do resgate), só que o que a casa deve é o preço pago;
- `revelacao_pedido` sem desfecho no prazo: erro da regra 11, e o recibo acusa;
- estornado por `"cancelado_pelo_jogador"`, com a chave de cancelamento certa: cancelado por quem comprou. Confere;
- estornado de qualquer outro jeito: erro, e o verificador mostra a carta que sairia, se já houver semente.

## Texto de resgate

É o que o aparelho exporta. JSON em UTF-8, com tudo o que é preciso para refazer a conta sem o servidor, menos a semente da casa:

```
{ "formato": "pacotes-de-cartas/resgate/1",
  "casa": "https://endereco-do-jogo",
  "compras": [ { "recibo": { "linha": <a linha `pedido` inteira>, "assinatura": <128 hex>, "chave_publica": <64 hex> },
                 "segredo_pedido": <64 hex>, "primeiro_envio_em": <UTC com segundos ou null> } ],
  "tabelas": { "<tabela_hash>": <a tabela inteira, como em publicacao_tabela> } }
```

Modo resgate do verificador, para cada compra:

1. a linha bate com o próprio hash e a assinatura confere com `chave_publica`;
2. `SHA-256(segredo_pedido)` é o `compromisso_pedido` da linha;
3. a tabela bate com o `tabela_hash` da linha;
4. a semente, colada à mão ou achada num registro (arquivo ou servidor), bate com o `server_seed_hash` da linha;
5. com tudo isso, mostra a carta e o valor. Sem a semente, diz que falta só ela e que a compra continua valendo. Se houver registro, confere também se a chave é da casa e o que ele diz da compra.

Compra que o jogador mandou cancelar e a casa ainda não cancelou vai no mesmo texto com `segredo_cancelamento` no lugar de `segredo_pedido`: `{ "recibo", "segredo_cancelamento", "primeiro_envio_em" }`. O verificador confere o recibo e que o SHA-256 dela é o `compromisso_cancelamento`, e diz que a casa deve devolver o preço. Uma compra com as duas chaves é inválida, e o texto não deve ser mostrado a ninguém.

A página de resgate do jogo (`/resgate.html`) aceita esse texto e manda cada compra em `POST /api/resgate`, com `{ "pedido_seq", "hash", "segredo_pedido", "primeiro_envio_em" }`. Não pede conta: quem tem recibo e segredo pode pedir, e a carta vai para a conta que comprou. A resposta é a carta e o `resultado` assinado; repetir devolve a mesma. Com `segredo_cancelamento` no lugar de `segredo_pedido`, a resposta é o `estorno` assinado, e o valor volta para a conta que comprou. Compra que já acabou em estorno devolve sempre essa linha, qualquer que seja a chave mandada.

## O que nem isto prova

- Recusar a compra antes do recibo não dá vantagem à casa: falta o segredo, e todas as cartas continuam possíveis com as chances da tabela.
- Depois de receber o segredo, a casa ainda pode ficar calada. Mas não tem mais saída: não consegue devolver o dinheiro sem ser acusada, o pedido fica na lista pública com o tempo correndo, e qualquer pessoa com o texto de resgate pode tentar de novo diante de testemunhas.
- Quem perde o aparelho sem ter exportado o resgate perde o segredo e a chave de cancelamento. O pedido fica aberto e o valor, preso. A conta segue com outro par. O que fazer com esse valor depois de muito tempo ainda não está decidido.
- A chave que assina os recibos vem do próprio registro da casa. O aparelho guarda a primeira que viu e para de comprar se a linha dela mudar, mas na primeira visita não tem com o que comparar. O verificador publicado fora do nosso endereço, com a âncora, é o que fecha isso.

- Cancelar não tem prazo, e a recompra paga o preço do dia: quem segura compras em aberto pode esperar a média das cartas subir. O jogo limita isso a 5 compras deixadas em aberto por conta em 7 dias. Um prazo para cancelar abriria outra brecha (a casa enrolaria até ele passar), por isso não há prazo na regra.

## Demonstração

`forcar` e `forcada` só existem com o servidor em modo de demonstração. O jogo recusa, antes de entregar o segredo, um recibo com `forcar` que não pediu, e o verificador avisa junto do veredito quando há alguma no registro.
