// node --test testes.mjs
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  LIMITE_DE_ERROS, canonico, cartaDoIndice, conferirAncora, conferirRecibo, conferirResgate, deHex, duracao, escolherIndice, hashLinha, hashTabela,
  importarChaveHmac, lerAncora, lerCabecalho, lerOts, lerRecibo, limiteSemVies, prepararTabela, separarRecibos, sha256Hex, sortear,
  verificarRegistro,
} from "./nucleo.js";
import { montar } from "./montar.mjs";
import {
  Gerador, TABELA_DEMO, TRABALHO_DE_TESTE, assinarRecibo, bitcoin, compactar, encadear, montarOts, parDeChaves, pendente,
  provar, reescrever, registroGrande, registroMisto, registroNovo, registroPequeno, sortearDeOutroJeito,
} from "./sintetico.mjs";

const HASH_TABELA = "0f31ed8af8c4698dbfa0a704e0b6044741b7e756c9f54436c3017a5cb359522d";
const SEMENTE = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const HASH_SEMENTE = "630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd";
const M = 2 ** 48;
const dadosDoVetor = (nonce) => ({ client_seed: "cliente-teste", nonce, pacote_id: "pacote-demo", tabela_hash: HASH_TABELA });

describe("vetores do item 13", () => {
  test("tabela e semente", async () => {
    assert.equal(canonico(TABELA_DEMO), '{"linhas":[{"card_id":"sv03.5-001","peso":600,"valor_centavos":103},{"card_id":"sv03.5-002","peso":280,"valor_centavos":103},{"card_id":"sv03.5-003","peso":110,"valor_centavos":1544},{"card_id":"sv03.5-199","peso":10,"valor_centavos":189942}],"pacote_id":"pacote-demo","preco_centavos":990,"teto_centavos":300000,"versao":1}');
    assert.equal(await hashTabela(TABELA_DEMO), HASH_TABELA);
    assert.equal(await sha256Hex(deHex(SEMENTE)), HASH_SEMENTE);
    assert.equal(limiteSemVies(1000), 281474976710000);
  });

  test("seis sorteios", async () => {
    const chave = await importarChaveHmac(deHex(SEMENTE));
    const pronta = prepararTabela(TABELA_DEMO);
    const esperados = [
      [59749206241838, 838, "sv03.5-002", "36577236b22e8e752f25a56f"],
      [171780165716565, 565, "sv03.5-001", "9c3bafc1ca55608addc5eeda"],
      [11726735484888, 888, "sv03.5-003", "0aaa57e727d86ee0b9c69913"],
      [92763911466198, 198, "sv03.5-001", "545e47fdacd63655fbf4016f"],
      [158460595803206, 206, "sv03.5-001", "901e7b861446ec91affd6724"],
      [102407131794675, 675, "sv03.5-002", "5d2384b68cf37ea9545c8edc"],
    ];
    for (const [nonce, [r, indice, carta, hmac]] of esperados.entries()) {
      const s = await sortear(chave, pronta, dadosDoVetor(nonce));
      assert.deepEqual([s.r, s.indice, s.carta, s.hmac.slice(0, 24), s.total], [r, indice, carta, hmac, 1000]);
      assert.equal(s.mensagem, `cliente-teste:${nonce}:pacote-demo:${HASH_TABELA}`);
    }
  });

  test("corrente do registro", async () => {
    const um = { seq: 1, tipo: "compromisso_semente", criado_em: "2026-12-21T23:00:00Z", dados: { jogador: "j_teste", server_seed_hash: HASH_SEMENTE }, hash_anterior: "0".repeat(64) };
    const h1 = await hashLinha(um);
    assert.equal(h1, "a91016a8d4fb8d849e7147024d3871ec2c9e47de20d1f27b6fda3753bd3d7567");
    const dois = { seq: 2, tipo: "abertura", criado_em: "2026-12-21T23:00:05Z", hash_anterior: h1, hash: "não entra na conta",
      dados: { jogador: "j_teste", nonce: 0, pacote_id: "pacote-demo", tabela_hash: HASH_TABELA, client_seed: "cliente-teste", carta: "sv03.5-002" } };
    assert.equal(await hashLinha(dois), "679dd554857483bacf3487a3f11160641c3ad9f695e5406e6781b4ab00efbb3a");
  });
});

describe("vetores do adendo v2", () => {
  // nonce: segredo, compromisso, r, índice e carta
  const VETORES = [
    ["d87516a6238ef25c44fcc0ca17ebf1d35e8774f5fde47e45844cfb6d3c395e1c", "843701c9b8e3366e56c966544932366d560434ddf830eb85d7eb8ab9bc1f789e", 72687597199568, 568, "sv03.5-001"],
    ["088b6a7852377e51cdbc86181ad40b73179db9bdbf73eb864aca46e799d0ecc2", "9d57f10df55a9f5a2bb36bdffd92774048883e9c88b3b74bb597e45e653669ad", 170008995569734, 734, "sv03.5-002"],
    ["741e9560ea5ca22c01c4f76a01f9070fa8136b7e56fd4c19c31b2a103fc1edab", "f4199e1d09c2d736ba53cde5f26d4ff4b519adf2d0b0b533323b18d3645fe66a", 232865855598529, 529, "sv03.5-001"],
    ["efb0db3ad26cee105734b95319885bf26c2179d5726160631f7a652d6dc48c43", "1fbefe3f45dcac908fb766e395ea0d52ac2bccee65093e09fed8c1168cab5f77", 238236847118157, 157, "sv03.5-001"],
    ["20d6bb3b883ec12729e639136211a6b596b649641bc050da5e40562f9b415090", "11ded4c0ec13d19596665a85d20c7458466a84f6d20e1961384c251c5d59b6e5", 178656036405189, 189, "sv03.5-001"],
    ["20e983bdc378db7f2cefd5f7c0600eb01ff6d8fdb3b37c56378b97b1b5b541d2", "96a2f2274a38ff7b8fc785b042766b22aa13757526f310767452ecd13b418a3b", 187120133057031, 31, "sv03.5-001"],
  ];

  test("segredo, compromisso, mensagem e seis sorteios", async () => {
    const chave = await importarChaveHmac(deHex(SEMENTE));
    const pronta = prepararTabela(TABELA_DEMO);
    for (const [nonce, [segredo, compromisso, r, indice, carta]] of VETORES.entries()) {
      assert.equal(await sha256Hex(`segredo-teste:${nonce}`), segredo);
      assert.equal(await sha256Hex(deHex(segredo)), compromisso);
      const s = await sortear(chave, pronta, { ...dadosDoVetor(nonce), protocolo: "v2", segredo_pedido: segredo });
      assert.deepEqual([s.r, s.indice, s.carta], [r, indice, carta]);
      assert.equal(s.mensagem, `v2:cliente-teste:${nonce}:pacote-demo:${HASH_TABELA}:${segredo}`);
      assert.equal(sortearDeOutroJeito(Buffer.from(SEMENTE, "hex"), TABELA_DEMO, HASH_TABELA, "cliente-teste", nonce, Buffer.from(segredo, "hex")).card_id, carta);
    }
  });

  test("sem protocolo v2, um segredo sobrando não muda a conta", async () => {
    const s = await sortear(await importarChaveHmac(deHex(SEMENTE)), prepararTabela(TABELA_DEMO), { ...dadosDoVetor(0), segredo_pedido: VETORES[0][0] });
    assert.equal(s.r, 59749206241838);
  });
});

describe("canônico e índice", () => {
  test("RFC 8785: exemplo do próprio RFC e ordem das chaves em UTF-16", () => {
    assert.equal(canonico({ numbers: [333333333.33333329, 1e30, 4.5, 2e-3, 0.000000000000000000000000001], string: "\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/", literals: [null, true, false] }),
      '{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}');
    assert.equal(canonico({ "\ufb33": 1, "\u{1f600}": 2, a: 3, 10: 4, 9: 5 }), '{"10":4,"9":5,"a":3,"\u{1f600}":2,"\ufb33":1}');
    assert.equal(canonico(-0), "0");
    for (const ruim of [NaN, Infinity, undefined, "\ud800", { a: undefined }]) assert.throws(() => canonico(ruim));
  });

  const comBlocos = (...blocos) => {
    const bytes = new Uint8Array(32).fill(0xff);
    blocos.forEach((r, b) => { for (let i = 0; i < 6; i++) bytes[6 * b + i] = Math.floor(r / 2 ** (8 * (5 - i))) % 256; });
    return bytes;
  };

  test("rejeita bloco a partir do limite e passa ao próximo", async () => {
    const limite = M - (M % 1000);
    const s = await escolherIndice(() => comBlocos(limite, M - 1, limite - 1), 1000);
    assert.deepEqual([s.r, s.indice, s.bloco, s.contador], [limite - 1, 999, 2, 0]);
  });

  test("esgota os 5 blocos, ignora os 2 bytes finais e usa o contador", async () => {
    const pedidos = [];
    const s = await escolherIndice((k) => { pedidos.push(k); return k < 2 ? comBlocos() : comBlocos(M - 1, 1234567); }, 1000);
    assert.deepEqual([pedidos, s.contador, s.bloco, s.indice], [[0, 1, 2], 2, 1, 567]);
  });

  test("rejeição de verdade, com vetores da referência em Python (total = 2^47 + 1)", async () => {
    const chave = await importarChaveHmac(deHex(SEMENTE));
    const pronta = prepararTabela({ ...TABELA_DEMO, linhas: [{ card_id: "a", peso: 2 ** 47, valor_centavos: 1 }, { card_id: "b", peso: 1, valor_centavos: 1 }] });
    const esperados = [
      [1, 0, 1, 106149542489818, "9c3bafc1ca55608addc5eeda226a6ed947716448b6ed082bdfa44762a907e091"],
      [4, 1, 0, 57781604915324, "348d5409187c877177aa1fa21c2736971c85c5f693e3bcc60de1eb57e8e2472b"],
      [861, 2, 1, 110567012773494, "fef278604987648f63852e760826c01b47ff89df24c1ab594e66933af6099f37"],
    ];
    for (const [nonce, contador, bloco, r, hmac] of esperados) {
      const s = await sortear(chave, pronta, dadosDoVetor(nonce));
      assert.deepEqual([s.contador, s.bloco, s.r, s.hmac], [contador, bloco, r, hmac]);
      assert.equal(s.mensagem, `cliente-teste:${nonce}:pacote-demo:${HASH_TABELA}${contador ? `:${contador}` : ""}`);
    }
  });

  test("totais extremos", () => {
    assert.equal(limiteSemVies(M), M);
    assert.equal(limiteSemVies(1), M);
    for (const ruim of [0, -1, 1.5, M + 1, NaN]) assert.throws(() => limiteSemVies(ruim));
  });

  test("ordem das cartas por bytes UTF-8 (não por UTF-16) e bordas do acumulado", () => {
    const linhas = ["\u{1f600}", "\uffee", "b", "a", "B"].map((card_id) => ({ card_id, peso: 2, valor_centavos: 1 }));
    const pronta = prepararTabela({ ...TABELA_DEMO, linhas });
    assert.deepEqual(Array.from({ length: 10 }, (_, i) => cartaDoIndice(pronta, i)),
      ["B", "B", "a", "a", "b", "b", "\uffee", "\uffee", "\u{1f600}", "\u{1f600}"]);
  });
});

const pequeno = registroPequeno();
const copia = () => structuredClone(pequeno);
/** Posição da n-ésima linha do tipo (e do jogador, se dito). */
const onde = (linhas, tipo, n = 0, jogador) =>
  linhas.map((l, i) => [l, i]).filter(([l]) => l.tipo === tipo && (!jogador || l.dados.jogador === jogador))[n][1];
const regras = (r) => [...new Set(r.erros.map((e) => e.regra))].sort();

test("registro íntegro confere", async () => {
  const cabeca = pequeno.at(-1);
  const r = await verificarRegistro(copia(), { ancoras: [`${cabeca.seq}:${cabeca.hash}`, { seq: 5, hash: pequeno[4].hash }] });
  assert.deepEqual(r.erros, []);
  assert.deepEqual(r.avisos.map((a) => [a.seq, a.regra]), [[null, "protocolo"], [20, "7"]]); // protocolo antigo e uma demonstração
  assert.equal(r.ok, true);
  assert.deepEqual(r.cabeca, { seq: cabeca.seq, hash: cabeca.hash });
  assert.deepEqual(r.contagens, { aberturas: 7, recalculadas: 4, aguardando: 2, semProva: 0, forcadas: 1, impossiveis: 0, forcadasRecalculadas: 1,
    conferem: 4, naoConferem: 0, sementesReveladas: 2, tabelas: 2, jogadores: 2,
    pedidos: { total: 0, abertos: 0, estornados: 0, semDesfecho: 0 }, aberturasPorSorteio: { v1: 7, v2: 0 }, resgates: { total: 0, maiorEsperaS: null } });
  const estados = [...r.aberturas.values()].map((a) => a.estado);
  assert.deepEqual(estados, ["confere", "aguardando", "confere", "confere", "confere", "forcada", "aguardando"]);

  const a = r.aberturas.get(9);
  assert.equal(a.cartaRecalculada, a.cartaRegistrada);
  assert.equal(await sha256Hex(deHex(a.sementeRevelada)), a.compromisso);
  assert.deepEqual([a.seqTabela, a.seqCompromisso, a.seqAtivacao, a.seqRevelacao], [2, 5, 6, 16]);
  assert.deepEqual(a.etapas, { compromissoAntes: true, sementeBate: true, tabelaAntes: true, tabelaAntesDaSemente: true, contaRefeita: true, cartaBate: true });
  const espera = r.aberturas.get(10);
  assert.deepEqual([espera.hmac, espera.sementeRevelada, espera.etapas.cartaBate], [null, null, null]);
});

/**
 * Cada caso altera a cópia e diz as regras que têm de aparecer, exatamente.
 * `encadeia` refaz a corrente até o fim (a casa reescrevendo tudo), para o erro não ser só o do hash.
 */
const ADULTERACOES = [
  { nome: "hash: conteúdo alterado sem refazer a corrente", regras: ["hash"], muda: (l) => { l[2].dados.valor_centavos = 99999; } },
  { nome: "1: linha refeita sozinha quebra a de baixo", regras: ["1"],
    muda: (l) => { l[2].dados.valor_centavos = 99999; l.splice(0, 3, ...encadear(l.slice(0, 3), 2)); } },
  { nome: "1: linha retirada do meio", regras: ["1"], muda: (l) => { l.splice(onde(l, "precos_do_dia", 1), 1); } },
  { nome: "1: seq pulado com a corrente refeita", regras: ["1"], encadeia: true, muda: (l) => { l.at(-1).seq += 1; } },
  { nome: "1: primeira linha sem os 64 zeros", regras: ["1", "hash"], muda: (l) => { l[0].hash_anterior = "f".repeat(64); } },
  { nome: "tempo: criado_em anda para trás", regras: ["tempo"], encadeia: true, muda: (l) => { l.at(-1).criado_em = "2026-12-21T14:00:00Z"; } },
  { nome: "sorteio: carta trocada com a corrente refeita até o fim", regras: ["sorteio"], encadeia: true, estado: "nao_confere",
    muda: (l) => trocarCarta(l[onde(l, "abertura", 1, "j_a")]) },
  { nome: "2: compromisso depois da ativação", regras: ["2"], encadeia: true, estado: "nao_confere",
    muda: (l) => { const i = onde(l, "compromisso_semente", 0, "j_a"); [l[i].dados, l[i + 1].dados] = [l[i + 1].dados, l[i].dados]; [l[i].tipo, l[i + 1].tipo] = [l[i + 1].tipo, l[i].tipo]; } },
  { nome: "2: dois compromissos para o mesmo par", regras: ["2"], encadeia: true, insere: true, estado: "nao_confere",
    muda: (l) => { const i = onde(l, "compromisso_semente", 0, "j_a"); const outro = structuredClone(l[i]); outro.dados.server_seed_hash = "a".repeat(64); l.splice(i + 1, 0, outro); } },
  { nome: "2: semente reaproveitada em outro par", regras: ["2"], encadeia: true,
    muda: (l) => { const velho = l[onde(l, "compromisso_semente", 0, "j_a")].dados.server_seed_hash; const novo = l[onde(l, "compromisso_semente", 2, "j_a")].dados.server_seed_hash; for (const x of l) if (x.dados.server_seed_hash === novo) x.dados.server_seed_hash = velho; } },
  { nome: "2: client_seed repetida pelo mesmo jogador em outro par", regras: ["2"], encadeia: true,
    muda: (l) => { const repetida = l[onde(l, "ativacao_semente", 0, "j_a")].dados.client_seed; for (const x of l) if (x.dados.jogador === "j_a" && x.dados.par === 3 && "client_seed" in x.dados) x.dados.client_seed = repetida; } },
  { nome: "3: par seguinte ativado sem revelar o anterior", regras: ["3"], encadeia: true, insere: true,
    muda: (l) => { l.splice(onde(l, "revelacao_semente"), 1); } },
  { nome: "3: numeração dos pares com salto", regras: ["3"], encadeia: true, muda: (l) => { for (const x of l) if (x.dados.jogador === "j_a" && x.dados.par === 3) x.dados.par = 4; } },
  { nome: "4: nonce pulado (resultado escondido, contagem ajustada)", regras: ["4"], encadeia: true, insere: true,
    muda: (l) => { l.splice(onde(l, "abertura", 1, "j_a"), 1); l[onde(l, "revelacao_semente")].dados.aberturas--; } },
  { nome: "4: última abertura do par escondida", regras: ["4"], encadeia: true, insere: true, muda: (l) => { l.splice(onde(l, "abertura", 4, "j_a"), 1); } },
  { nome: "4: nonce repetido", regras: ["4", "sorteio"], encadeia: true, prepara: nonceRepetido },
  { nome: "4: client_seed trocada na abertura", regras: ["4"], encadeia: true, muda: (l) => { l[onde(l, "abertura", 0, "j_b")].dados.client_seed = "outra"; } },
  { nome: "4: abertura depois da revelação", regras: ["4"], encadeia: true, insere: true,
    muda: (l) => { const i = onde(l, "revelacao_semente", 1); [l[i - 1], l[i]] = [l[i], l[i - 1]]; [l[i - 1].criado_em, l[i].criado_em] = [l[i].criado_em, l[i - 1].criado_em]; l[i - 1].dados.aberturas--; } },
  { nome: "5: tabela alterada com a corrente refeita", regras: ["5"], encadeia: true, estado: "nao_confere",
    muda: (l) => { l[1].dados.tabela.linhas[3].peso = 11; } },
  { nome: "5: versão da tabela com salto", regras: ["5", "6"], encadeia: true, muda: (l) => trocarTabela(l[onde(l, "publicacao_tabela", 1)], { versao: 3 }) },
  { nome: "5: tabela publicada em cima da hora", regras: ["5"], encadeia: true, estado: "nao_confere",
    muda: (l) => { const i = onde(l, "publicacao_tabela", 1); l[i].criado_em = "2026-12-21T09:30:01Z"; l[i + 1].criado_em = "2026-12-21T09:30:02Z"; } },
  { nome: "5: vale_desde fora do meio-dia", regras: ["5"], encadeia: true, muda: (l) => { l[onde(l, "publicacao_tabela", 1)].dados.vale_desde = "2026-12-21T14:59:00Z"; } },
  { nome: "5: inaugural depois de compromisso", regras: ["5"], encadeia: true, insere: true,
    muda: (l) => { const t = structuredClone(l[1]); trocarTabela(t, { pacote_id: "outro" }); t.dados.pacote_id = "outro"; t.criado_em = t.dados.vale_desde = l[8].criado_em; l.splice(8, 0, t); } },
  { nome: "6: tabela fora de vigência", regras: ["6"], encadeia: true, estado: "nao_confere", prepara: tabelaVelha },
  { nome: "6: valor diferente do da tabela", regras: ["6"], encadeia: true, muda: (l) => { l[onde(l, "abertura", 1, "j_a")].dados.valor_centavos += 1; } },
  { nome: "6: preço diferente do da tabela", regras: ["6"], encadeia: true, muda: (l) => { l[onde(l, "abertura", 0, "j_b")].dados.preco_centavos = 991; } },
  { nome: "6: tabela que nunca foi publicada", regras: ["6"], encadeia: true, estado: "nao_confere", muda: (l) => { l[onde(l, "abertura", 0, "j_a")].dados.tabela_hash = "b".repeat(64); } },
  { nome: "7: carta_sorteada da forçada não é a do sorteio", regras: ["7"], encadeia: true,
    muda: (l) => { const d = l[onde(l, "abertura", 4, "j_a")].dados; d.carta_sorteada = TABELA_DEMO.linhas.find((c) => c.card_id !== d.carta_sorteada).card_id; } },
  { nome: "7: forçada sem a marca", regras: ["7", "sorteio"], encadeia: true, muda: (l) => { delete l[onde(l, "abertura", 4, "j_a")].dados.forcada; } },
  { nome: "revelacao: semente que não bate com o compromisso", regras: ["revelacao"], encadeia: true, estado: "nao_confere",
    muda: (l) => { const d = l[onde(l, "revelacao_semente")].dados; d.server_seed = "00".repeat(32); d.server_seed_hash = createHash("sha256").update(Buffer.alloc(32)).digest("hex"); } },
  { nome: "8: recompra dupla", regras: ["8"], encadeia: true, insere: true, muda: (l) => { const i = onde(l, "recompra"); l.splice(i + 1, 0, structuredClone(l[i])); } },
  { nome: "8: recompra por outro jogador", regras: ["8"], encadeia: true, muda: (l) => { l[onde(l, "recompra")].dados.jogador = "j_b"; } },
  { nome: "8: carta recomprada diferente", regras: ["8"], encadeia: true, muda: (l) => { l[onde(l, "recompra")].dados.carta = "sv03.5-199"; } },
  { nome: "8: recompra antes da abertura", regras: ["8"], encadeia: true, muda: (l) => { l[onde(l, "recompra")].dados.abertura_seq = l.length; } },
  { nome: "8: pagamento diferente do percentual", regras: ["8"], encadeia: true, muda: (l) => { l[onde(l, "recompra")].dados.pago_centavos += 1; } },
  { nome: "9: saldo negativo", regras: ["9"], encadeia: true, muda: (l) => { l.at(-1).dados.valor_centavos = -20000; } },
  { nome: "10: par antigo usado com tabela nova", regras: ["10"], estado: "nao_confere", prepara: () => trocaDeTabela(false) },
  { nome: "formato: id de abertura repetido", regras: ["formato"], encadeia: true, muda: (l) => { l[onde(l, "abertura", 0, "j_b")].dados.abertura = l[onde(l, "abertura", 2, "j_a")].dados.abertura; } },
  { nome: "formato: evento desconhecido", regras: ["formato"], encadeia: true, muda: (l) => { l.at(-1).tipo = "bonus"; } },
  { nome: "formato: campo fora do hash da linha", regras: ["formato"], muda: (l) => { l.at(-1).obs = "por fora"; } },
];

function trocarCarta(linha) {
  const d = linha.dados;
  const outra = TABELA_DEMO.linhas.find((c) => c.card_id !== d.carta && c.valor_centavos !== 189942);
  d.carta = outra.card_id;
  d.valor_centavos = outra.valor_centavos;
}
function trocarTabela(linha, mudanca) {
  Object.assign(linha.dados.tabela, mudanca);
  if (mudanca.versao) linha.dados.versao = mudanca.versao;
  linha.dados.tabela_hash = createHash("sha256").update(canonico(linha.dados.tabela)).digest("hex");
}
/** Tudo coerente, menos a versão: a casa sorteou às 15:00Z com a tabela da véspera. */
function tabelaVelha() {
  const g = new Gerador();
  g.precos("2026-12-20");
  g.tabela = g.publicar(TABELA_DEMO, "2026-12-20");
  g.credito("j_a");
  g.novoPar("j_a");
  g.publicar({ ...TABELA_DEMO, versao: 2 }, "2026-12-20", "2026-12-21T15:00:00Z");
  g.irPara("2026-12-21T15:00:00Z");
  g.abrir("j_a");
  g.revelar("j_a");
  return g.linhas;
}
/** Tabela nova entra em vigor; o jogador troca de par antes de usá-la, ou não. */
function trocaDeTabela(trocaOPar) {
  const g = new Gerador();
  g.precos("2026-12-20");
  g.tabela = g.publicar(TABELA_DEMO, "2026-12-20");
  g.credito("j_a");
  g.novoPar("j_a");
  g.abrir("j_a");
  const nova = g.publicar({ ...TABELA_DEMO, versao: 2 }, "2026-12-20", "2026-12-21T15:00:00Z");
  g.abrir("j_a"); // a versão 1 ainda vale: o par antigo serve
  g.irPara("2026-12-21T15:00:00Z");
  g.tabela = nova;
  if (trocaOPar) {
    g.revelar("j_a");
    g.novoPar("j_a");
  }
  g.abrir("j_a");
  g.revelar("j_a");
  return g.linhas;
}
/** Repete o nonce até a carta "nova" ser outra: o caso de quem tenta de novo até gostar do resultado. */
function nonceRepetido() {
  const l = copia();
  const i = onde(l, "abertura", 1, "j_a");
  l[i].dados.nonce = 0;
  const primeira = l[onde(l, "abertura", 0, "j_a")].dados.carta;
  const outra = TABELA_DEMO.linhas.find((c) => c.card_id !== primeira);
  l[i].dados.carta = outra.card_id;
  l[i].dados.valor_centavos = outra.valor_centavos;
  return l;
}

describe("adulterações", () => {
  for (const caso of ADULTERACOES) {
    test(caso.nome, async () => {
      const linhas = caso.prepara ? caso.prepara() : copia();
      caso.muda?.(linhas);
      if (caso.insere) corrigirReferencias(linhas);
      if (caso.encadeia) encadear(linhas, 0, caso.insere);
      const r = await verificarRegistro(linhas);
      assert.equal(r.ok, false);
      assert.deepEqual(regras(r), caso.regras, JSON.stringify(r.erros, null, 1));
      if (caso.estado) assert.ok([...r.aberturas.values()].some((a) => a.estado === caso.estado));
    });
  }

  /** Depois de inserir ou tirar linhas, a recompra continua apontando para a abertura certa. */
  function corrigirReferencias(linhas) {
    for (const l of linhas) {
      if (l.tipo === "recompra") l.dados.abertura_seq = 1 + linhas.findIndex((x) => x.tipo === "abertura" && x.dados.abertura === l.dados.abertura);
    }
  }

  test("10: tabela nova com par trocado depois da publicação confere", async () => {
    const r = await verificarRegistro(trocaDeTabela(true));
    assert.deepEqual([r.ok, r.erros, r.contagens.conferem], [true, [], 3]);
    assert.ok([...r.aberturas.values()].every((a) => a.etapas.tabelaAntesDaSemente));
  });

  test("10: só a abertura que juntou par antigo e tabela nova é acusada", async () => {
    const r = await verificarRegistro(trocaDeTabela(false));
    assert.deepEqual(r.erros.map((e) => [e.seq, e.regra]), [[9, "10"]]);
    assert.deepEqual([...r.aberturas.values()].map((a) => a.etapas.tabelaAntesDaSemente), [true, true, false]);
  });

  test("4: mais de 1.000 aberturas no par", async () => {
    const g = new Gerador();
    g.precos("2026-12-20");
    g.tabela = g.publicar(TABELA_DEMO, "2026-12-20");
    g.credito("j_a", 1e6);
    g.novoPar("j_a");
    for (let i = 0; i < 1001; i++) g.abrir("j_a");
    g.revelar("j_a");
    const r = await verificarRegistro(g.linhas);
    assert.deepEqual([r.totalErros, r.erros[0].regra, r.erros[0].seq], [1, "4", 1006]);
  });

  test("uma linha adulterada não impede a conferência do resto", async () => {
    const linhas = copia();
    const i = onde(linhas, "abertura", 1, "j_a");
    trocarCarta(linhas[i]);
    const r = await verificarRegistro(linhas);
    assert.deepEqual(regras(r), ["hash", "sorteio"]);
    assert.ok(r.erros.every((e) => e.seq === i + 1));
    assert.deepEqual([r.contagens.recalculadas, r.contagens.conferem, r.contagens.naoConferem], [4, 3, 1]);
  });
});

describe("âncora", () => {
  const ancora = `${pequeno.length}:${pequeno.at(-1).hash}`;

  test("corte do fim: a corrente sozinha não vê, a âncora vê", async () => {
    const cortado = copia().slice(0, -3);
    assert.equal((await verificarRegistro(cortado)).ok, true);
    const r = await verificarRegistro(cortado, { ancoras: [ancora] });
    assert.deepEqual([r.ok, regras(r)], [false, ["ancora"]]);
    assert.match(r.erros[0].mensagem, /cortadas do fim/);
  });

  test("registro reescrito inteiro e coerente: só a âncora vê", async () => {
    const reescrito = copia();
    reescrito[2].dados.valor_centavos += 100;
    encadear(reescrito);
    assert.equal((await verificarRegistro(reescrito)).ok, true);
    assert.deepEqual(regras(await verificarRegistro(reescrito, { ancoras: [ancora] })), ["ancora"]);
  });

  test("leitura e conferência avulsa", async () => {
    const r = await verificarRegistro(copia());
    assert.equal(conferirAncora(r, ` ${ancora.toUpperCase()} `).confere, true);
    assert.equal(conferirAncora(r, "lixo").confere, false);
    assert.equal(lerAncora(`0:${"a".repeat(64)}`), null);
    assert.equal((await verificarRegistro(copia(), { ancoras: ["lixo", null, 3] })).totalErros, 3);
  });
});

describe("dado malformado", () => {
  test("lixo vira erro, nunca exceção", async () => {
    for (const lixo of [null, undefined, "x", {}, [], [null], [[]], [1, "a"], [{}], [{ seq: 1, tipo: "abertura", dados: null }], [{ tipo: "__proto__", dados: {} }]]) {
      const r = await verificarRegistro(lixo);
      assert.equal(r.ok, false);
      assert.ok(r.totalErros > 0);
    }
  });

  test("cada campo trocado por lixo, em cada linha, é acusado e não derruba nada", async () => {
    const lixos = [null, -1, 1.5, "\ud800", { a: 1 }, [], 1e300];
    const provas = [];
    for (let i = 0; i < pequeno.length; i++) {
      const caminhos = [...Object.keys(pequeno[i]).map((c) => [c]), ...Object.keys(pequeno[i].dados).map((c) => ["dados", c])];
      for (const [n, caminho] of caminhos.entries()) {
        const linhas = copia();
        const alvo = caminho.length === 1 ? linhas[i] : linhas[i].dados;
        alvo[caminho.at(-1)] = lixos[(i + n) % lixos.length];
        provas.push(verificarRegistro(linhas).then((r) => assert.equal(r.ok, false, `linha ${i + 1}, ${caminho.join(".")}`)));
      }
    }
    assert.ok(provas.length > 200);
    await Promise.all(provas);
  });

  test("tabela com lixo dentro e dados aninhados demais", async () => {
    for (const linhasRuins of [null, [], [null], [{ card_id: "a", peso: -1 }], [{ card_id: "a", peso: 2 ** 49, valor_centavos: 1 }], [{ card_id: "a", peso: 1, valor_centavos: 1 }, { card_id: "a", peso: 1, valor_centavos: 1 }]]) {
      const linhas = copia();
      linhas[1].dados.tabela.linhas = linhasRuins;
      assert.ok(regras(await verificarRegistro(linhas)).includes("5"));
    }
    const fundo = copia();
    let poco = {};
    for (let i = 0; i < 50000; i++) poco = { poco };
    fundo.at(-1).dados.motivo = poco;
    assert.ok(regras(await verificarRegistro(fundo)).includes("hash"));
  });

  test("linha ilegível no meio: um buraco, e o resto segue", async () => {
    const linhas = copia();
    linhas[onde(linhas, "ajuste")] = null;
    linhas[0] = "ilegível";
    const r = await verificarRegistro(linhas);
    assert.deepEqual(regras(r), ["formato"]);
    assert.deepEqual([r.totalErros, r.contagens.conferem], [2, 4]);
  });

  test("a lista para em 200 erros, mas todos são contados", async () => {
    const linhas = registroGrande({ jogadores: 5, pares: 1, aberturasPorPar: 60, cartas: 5 });
    for (const l of linhas) l.hash = "0".repeat(64);
    const r = await verificarRegistro(linhas);
    assert.equal(r.erros.length, LIMITE_DE_ERROS);
    assert.equal(r.totalErros, linhas.length * 2 - 1);
  });
});

// ---------------------------------------------------------------------------
// Protocolo 2
// ---------------------------------------------------------------------------

const novo = registroNovo();
const copiaNova = () => structuredClone(novo.linhas);
const verificar = (linhas, opcoes) => verificarRegistro(linhas, { trabalhoMinimoBits: TRABALHO_DE_TESTE, ...opcoes });
const mais = (linhas, segundos) => Date.parse(linhas.at(-1).criado_em) + segundos * 1000;
const DIA = 86400;

/** O registro novo sem o bloco falso: passa com o trabalho mínimo de verdade, como a linha de comando exige. */
function registroSemConfirmacao() {
  const g = registroNovo();
  g.linhas = reescrever(g.linhas.filter((l) => l.tipo !== "ancora_confirmada"));
  return g;
}

/** Começo comum: tabela inaugural, protocolo e um par ativo para j_a. */
function comeco(inicio) {
  const g = new Gerador(inicio);
  g.precos("2026-12-20");
  g.tabela = g.publicar(TABELA_DEMO, "2026-12-20");
  g.protocolo();
  g.credito("j_a");
  g.novoPar("j_a");
  return g;
}

test("protocolo 2 no meio de um registro antigo: tudo confere, inclusive o par ativado antes", async () => {
  const r = await verificar(copiaNova(), { recibos: novo.linhas.filter((l) => l.tipo === "pedido").map((l) => compactar(novo.recibo(l))) });
  assert.deepEqual([r.ok, r.erros, r.avisos.map((a) => a.regra)], [true, [], ["7"]]);
  assert.equal(r.protocoloDesde, 16);
  assert.deepEqual(r.contagens.pedidos, { total: 8, abertos: 1, estornados: 0, semDesfecho: 0 });
  assert.deepEqual([r.contagens.aberturas, r.contagens.recalculadas, r.contagens.aguardando, r.contagens.forcadasRecalculadas], [10, 7, 2, 1]);
  assert.deepEqual(r.ancorasDiarias, [
    { dia: "2026-12-20", seq: 25, ateSeq: 24, estado: "confirmada", altura: 929000, blocoEm: "2026-12-21T05:00:00Z" },
    { dia: "2026-12-21", seq: 42, ateSeq: 41, estado: "pendente", altura: null, blocoEm: null }]);
  assert.deepEqual([r.verificadorPublicado.seq, r.verificadorPublicado.arquivo, r.verificadorPublicado.bytes], [17, "verificador.html", 123456]);
  assert.ok(r.recibos.every((x) => x.confere === true));
  assert.deepEqual([r.recibos[0].seq, r.recibos[0].desfechoSeq, r.recibos.at(-1).desfechoSeq], [18, 19, null]);

  const antiga = r.aberturas.get(12);
  assert.ok(!("pedidoSeq" in antiga) && !("pedidoAntes" in antiga.etapas));
  const nova = r.aberturas.get(19); // par antigo, compra nova
  assert.deepEqual([nova.estado, nova.nonce, nova.pedidoSeq, nova.etapas.pedidoAntes, nova.seqAtivacao < r.protocoloDesde], ["confere", 2, 18, true, true]);
});

const doJogador = (l, tipo, n, jogador) => l[onde(l, tipo, n, jogador)];
const tirar = (l, linha) => l.splice(l.indexOf(linha), 1);
const paraTras = (linha, segundos) => { linha.criado_em = new Date(Date.parse(linha.criado_em) - segundos * 1000).toISOString().replace(".000Z", "Z"); };

/**
 * Como em ADULTERACOES, mas a casa reescreve tudo com capricho (corrente, citações e âncoras).
 * `prepara` devolve um registro pronto; `opcoes` vai para o verificador; `diz` é um pedaço da mensagem.
 */
const ATAQUES = [
  { nome: "protocolo: prazo afrouxado", regras: ["protocolo"], muda: (l) => { doJogador(l, "protocolo", 0).dados.prazo_desfecho_s = 86400; } },
  { nome: "protocolo: valor faltando", regras: ["protocolo"], muda: (l) => { delete doJogador(l, "protocolo", 0).dados.recompra; } },
  { nome: "protocolo: versão desconhecida", regras: ["protocolo"], diz: /só conhece a 2 e a 3/, muda: (l) => { doJogador(l, "protocolo", 0).dados.versao = 4; } },
  { nome: "protocolo: evento novo antes da linha protocolo", regras: ["formato"], muda: (l) => { const v = doJogador(l, "verificador_publicado", 0); const p = doJogador(l, "protocolo", 0); [v.tipo, p.tipo, v.dados, p.dados] = [p.tipo, v.tipo, p.dados, v.dados]; } },

  { nome: "11: a casa some com um pedido de carta boa", regras: ["11"], prepara: () => cartaBoa({ revela: true }), diz: /Teria saído a carta sv03\.5-(003|199)/ },
  { nome: "11: pedido sem desfecho e a vida segue no mesmo par", regras: ["11"],
    muda: (l) => { tirar(l, doJogador(l, "abertura", 3, "j_a")); doJogador(l, "revelacao_semente", 1, "j_a").dados.aberturas--; } },
  { nome: "11: pedido no fim do registro, 16 minutos depois", regras: ["11"], opcoes: (l) => ({ agora: mais(l, 16 * 60) }), muda: () => {} },
  { nome: "11: estorno e, depois, a semente aparece", regras: ["11"], diz: /estorno indevido.*Teria saído a carta sv03\.5-/, prepara: () => {
    const g = comeco(); g.estornar(g.pedir("j_a")); g.revelar("j_a"); return g.linhas; } },
  { nome: "11: estorno de valor menor", regras: ["11", "13"], diz: /estornou 989/, prepara: () => comPerda((l) => { doJogador(l, "estorno", 0).dados.valor_centavos--; }) },
  { nome: "11: estorno para outro jogador", regras: ["11", "13"], diz: /outro jogador/, prepara: () => comPerda((l) => { doJogador(l, "estorno", 0).dados.jogador = "j_b"; }) },
  { nome: "11: estorno e o par segue em uso", regras: ["11"], quantos: 1, diz: /sem o par_perdido/, prepara: () => {
    const g = comeco(); g.estornar(g.pedir("j_a")); g.abrir("j_a"); return g.linhas; } },
  { nome: "11: estorno, outra linha no meio e só então o par_perdido", regras: ["11", "13"], quantos: 2, diz: /sem o par_perdido/, prepara: () => {
    const g = comeco(); g.estornar(g.pedir("j_a")); g.credito("j_b"); g.perder("j_a"); return g.linhas; } },
  { nome: "11: estorno seguido do par_perdido de outro jogador", regras: ["11"], quantos: 1, diz: /sem o par_perdido/, prepara: () => {
    const g = comeco(); g.novoPar("j_b"); g.estornar(g.pedir("j_a")); g.perder("j_b"); return g.linhas; } },
  { nome: "11: linha ilegível depois do estorno", regras: ["11", "formato"], prepara: () => { const g = comeco(); g.estornar(g.pedir("j_a")); return [...g.linhas, null]; } },
  { nome: "11: par declarado perdido com pedido em aberto", regras: ["11", "13"], quantos: 2, diz: /perdido com o pedido/, prepara: () => {
    const g = comeco(); g.pedir("j_a"); g.perder("j_a"); return g.linhas; } },
  { nome: "11: a semente perdida reaparece, com estorno", regras: ["11", "13"], quantos: 2, diz: /mas tinha a semente\. Teria saído a carta sv03\.5-/, estado: "nao_confere", prepara: () => {
    const g = comeco(); g.abrir("j_a"); g.estornar(g.pedir("j_a")); g.perder("j_a"); g.revelar("j_a"); return g.linhas; } },
  { nome: "11: a semente perdida reaparece, sem estorno", regras: ["11", "13"], quantos: 2, diz: /mas tinha a semente$/, estado: "nao_confere", prepara: () => {
    const g = comeco(); g.abrir("j_a"); g.perder("j_a"); g.revelar("j_a"); return g.linhas; } },
  { nome: "11: a semente reaparece num par perdido que nunca foi usado", regras: ["11"], quantos: 1, prepara: () => {
    const g = comeco(); g.perder("j_a"); g.revelar("j_a"); return g.linhas; } },
  { nome: "3: pedido depois do par_perdido", regras: ["3", "13"], quantos: 2, diz: /pedido depois de o par 1/, prepara: () => {
    const g = comeco(); g.abrir("j_a"); g.perder("j_a"); g.pedir("j_a"); return g.linhas; } },
  { nome: "3: abertura depois do par_perdido", regras: ["11", "13", "3"], diz: /abertura depois de o par 1/, prepara: () => {
    const g = comeco(); const p = g.pedir("j_a"); g.perder("j_a"); g.sortear(p); return g.linhas; } },
  { nome: "3: dois par_perdido", regras: ["13", "3"], quantos: 2, diz: /já tinha terminado/, prepara: () => {
    const g = comeco(); g.abrir("j_a"); g.perder("j_a"); g.perder("j_a"); return g.linhas; } },
  { nome: "3: par_perdido depois da revelação", regras: ["3"], quantos: 1, diz: /já tinha terminado/, prepara: () => {
    const g = comeco(); g.abrir("j_a"); g.revelar("j_a"); g.perder("j_a"); return g.linhas; } },
  { nome: "3: par perdido sem ativação", regras: ["3"], prepara: () => comPerda((l) => { l.splice(onde(l, "ativacao_semente"), 1); l.splice(onde(l, "pedido"), 2); }) },
  { nome: "4: par perdido esconde aberturas na contagem", regras: ["13", "4"], quantos: 2, diz: /diz 0 aberturas, mas o registro mostra 1/, estado: "nao_confere", prepara: () => {
    const g = comeco(); g.abrir("j_a"); g.perder("j_a").dados.aberturas = 0; return encadear(g.linhas); } },
  ...["server_seed_hash", "client_seed"].map((campo) => ({ nome: `4: par perdido com ${campo} diferente da ativação`, regras: ["13", "4"], quantos: 2, diz: new RegExp(campo),
    prepara: () => comPerda((l) => { doJogador(l, "par_perdido", 0).dados[campo] = "e".repeat(64); }) })),
  { nome: "formato: par perdido por outro motivo", regras: ["13", "formato"], quantos: 2, prepara: () => comPerda((l) => { doJogador(l, "par_perdido", 0).dados.motivo = "manutencao"; }) },
  { nome: "13: estorno e par_perdido para fugir de carta boa, acusado na hora", regras: ["13"], quantos: 1, diz: /0 aberturas e 1 estorno sem prova/, prepara: fugaDaCartaBoa },
  { nome: "13: par antigo, só com aberturas de antes do protocolo, declarado perdido", regras: ["13"], quantos: 1, diz: /2 aberturas e 0 estornos/, estado: "sem_prova", prepara: () => {
    const g = new Gerador(); g.precos("2026-12-20"); g.tabela = g.publicar(TABELA_DEMO, "2026-12-20"); g.credito("j_a"); g.novoPar("j_a"); g.abrir("j_a"); g.abrir("j_a");
    g.protocolo(); g.perder("j_a"); return g.linhas; } },
  { nome: "13: par perdido não acusa também o prazo de 8 dias", regras: ["13"], quantos: 1, prepara: () => {
    const g = comeco(); g.abrir("j_a"); g.relogio += 20 * DIA * 1000; g.perder("j_a"); return g.linhas; }, opcoes: (l) => ({ agora: mais(l, 60 * DIA) }) },
  { nome: "11: dois desfechos para o mesmo pedido", regras: ["11"], prepara: () => {
    const g = comeco(); const p = g.pedir("j_a"); g.sortear(p); g.sortear(p); g.revelar("j_a"); return g.linhas; } },
  { nome: "11: abertura e estorno do mesmo pedido", regras: ["11"], diz: /já tinha desfecho/, prepara: () => {
    const g = comeco(); const p = g.pedir("j_a"); g.sortear(p); g.estornar(p); return g.linhas; } },
  { nome: "11: abertura sem pedido", regras: ["11"], diz: /sem pedido/, estado: "nao_confere",
    muda: (l) => { const a = doJogador(l, "abertura", 5, "j_a"); tirar(l, doJogador(l, "pedido", 3, "j_a")); delete a.dados.pedido; delete a.dados.pedido_seq; } },
  { nome: "11: abertura cita pedido que não existe", regras: ["11"], estado: "nao_confere", muda: (l) => { tirar(l, doJogador(l, "pedido", 3, "j_a")); } },
  { nome: "11: abertura citando um pedido que vem depois", regras: ["11"], prepara: () => {
    const g = comeco(); const p = g.pedir("j_a"); g.sortear(p); const l = g.linhas; const n = l.length; [l[n - 2], l[n - 1]] = [l[n - 1], l[n - 2]];
    [l[n - 2].criado_em, l[n - 1].criado_em] = [l[n - 1].criado_em, l[n - 2].criado_em]; l[n - 2].dados.pedido_seq = n; l.forEach((x, i) => { x.seq = i + 1; });
    encadear(l); return l; }, opcoes: (l) => ({ agora: mais(l, 3600) }) },
  ...[["jogador", "j_b"], ["par", 1], ["nonce", 7], ["client_seed", "outra"], ["server_seed_hash", "e".repeat(64)], ["preco_centavos", 1], ["versao", 1], ["tabela_hash", "f".repeat(64)], ["pacote_id", "outro"]]
    .map(([campo, valor]) => ({ nome: `11: abertura com ${campo} diferente do pedido`, regras: ["11"], diz: new RegExp(`não repete o pedido.*${campo}`), estado: "nao_confere",
      muda: (l) => { doJogador(l, "abertura", 5, "j_a").dados[campo] = valor; } })),
  { nome: "11: demonstração que o pedido não pediu", regras: ["11"], muda: (l) => { delete doJogador(l, "pedido", 0, "j_b").dados.forcar; } },
  { nome: "11: pedido de demonstração aberto como se fosse sorteio", regras: ["11", "sorteio"],
    muda: (l) => { const d = doJogador(l, "abertura", 1, "j_b").dados; delete d.forcada; delete d.carta_sorteada; } },
  { nome: "11: dois pedidos em aberto do mesmo jogador", regras: ["11"], diz: /já tinha o pedido/, prepara: () => {
    const g = comeco(); const a = g.pedir("j_a"); const b = g.pedir("j_a"); g.sortear(a); g.sortear(b); return g.linhas; } },
  { nome: "11: chave de idempotência repetida", regras: ["11"], muda: (l) => { doJogador(l, "pedido", 1, "j_a").dados.chave_idempotencia = doJogador(l, "pedido", 0, "j_a").dados.chave_idempotencia; } },
  { nome: "11: par revelado com pedido em aberto", regras: ["11", "4"], diz: /ainda em aberto/, prepara: () => {
    const g = comeco(); const p = g.pedir("j_a"); g.revelar("j_a"); g.sortear(p); return g.linhas; } },
  { nome: "sorteio: carta trocada na abertura do protocolo 2", regras: ["sorteio"], estado: "nao_confere", muda: (l) => trocarCarta(doJogador(l, "abertura", 3, "j_a")) },

  { nome: "4: nonce pulado nos pedidos", regras: ["4"], muda: (l) => { for (const x of [doJogador(l, "pedido", 3, "j_a"), doJogador(l, "abertura", 5, "j_a")]) x.dados.nonce = 1; } },
  { nome: "4: par antigo recomeça a contagem no protocolo 2", regras: ["4", "sorteio"], muda: (l) => { const a = doJogador(l, "abertura", 2, "j_a"); doJogador(l, "pedido", 0, "j_a").dados.nonce = a.dados.nonce = 0;
    a.dados.carta = TABELA_DEMO.linhas.find((c) => c.card_id !== doJogador(l, "abertura", 0, "j_a").dados.carta && c.valor_centavos === a.dados.valor_centavos)?.card_id ?? "sv03.5-002"; } },
  { nome: "4: revelação conta aberturas a menos", regras: ["4"], muda: (l) => { doJogador(l, "revelacao_semente", 0, "j_a").dados.aberturas--; } },
  { nome: "6: tabela sem conferência usada como se valesse", regras: ["6"], diz: /não passou na conferência/, muda: (l) => { tirar(l, doJogador(l, "conferencia_tabela", 0)); } },
  { nome: "6: preço do pedido diferente da tabela", regras: ["6"], muda: (l) => { for (const x of [doJogador(l, "pedido", 3, "j_a"), doJogador(l, "abertura", 5, "j_a")]) x.dados.preco_centavos = 991; } },
  { nome: "6: tabela freada usada assim mesmo", regras: ["6"], prepara: () => comTabelaNova({ mudanca: { "sv03.5-199": 1 }, usaNova: true }) },
  { nome: "9: pedido sem saldo, mesmo estornado", regras: ["9"], prepara: () => {
    const g = comeco(); g.linha("ajuste", { jogador: "j_a", valor_centavos: -19500, motivo: "teste" }); g.estornar(g.pedir("j_a")); return g.linhas; } },
  { nome: "10: par antigo depois de uma decisão de tabela, até a que freou", regras: ["10"], diz: /última conferência/, prepara: () => comTabelaNova({ mudanca: { "sv03.5-199": 1 }, trocaOPar: false }) },
  { nome: "10: par trocado entre a publicação e a conferência", regras: ["10"], diz: /última conferência/, prepara: () => comTabelaNova({ trocaAntes: true, trocaOPar: false, usaNova: true }) },

  { nome: "12: âncora com o hash trocado", regras: ["12"], semCarimbo: true, muda: (l) => { doJogador(l, "ancora_diaria", 1).dados.ate_hash = "a".repeat(64); } },
  { nome: "12: prova de outro hash", regras: ["12"], diz: /carimba outro hash/, semCarimbo: true, muda: (l) => { doJogador(l, "ancora_diaria", 1).dados.prova = provar("a".repeat(64)).prova; } },
  { nome: "12: prova ilegível", regras: ["12"], semCarimbo: true, muda: (l) => { doJogador(l, "ancora_diaria", 1).dados.prova = "AAAA"; } },
  { nome: "12: passado reescrito sem carimbar de novo", regras: ["12"], semCarimbo: true, diz: /não é o hash da linha 24/, muda: (l) => { l[4].dados.valor_centavos += 100; } },
  { nome: "12: âncora que volta atrás", regras: ["12"], diz: /volta atrás/, semCarimbo: true, muda: (l) => {
    const d = doJogador(l, "ancora_diaria", 1).dados; d.ate_seq = 20; d.ate_hash = l[19].hash; d.prova = provar(d.ate_hash).prova; } },
  { nome: "12: âncora de linha futura", regras: ["12"], diz: /ainda não existia/, semCarimbo: true, muda: (l) => { doJogador(l, "ancora_diaria", 1).dados.ate_seq = 42; } },
  { nome: "12: duas âncoras no mesmo dia", regras: ["12"], diz: /já tinha âncora/, muda: (l) => { doJogador(l, "ancora_diaria", 1).dados.dia = "2026-12-20"; } },
  { nome: "12: bloco sem trabalho", regras: ["12"], diz: /não prova trabalho/, ancora: "invalida", prepara: () => comConfirmacao("2026-12-21T05:00:00Z", { semTrabalho: true }) },
  { nome: "12: bloco com trabalho de menos para o Bitcoin", regras: ["12"], diz: /trabalho de menos/, ancora: "invalida", prepara: () => comConfirmacao("2026-12-21T05:00:00Z"), opcoes: () => ({ trabalhoMinimoBits: undefined }) },
  { nome: "12: alvo impossível no cabeçalho", regras: ["12"], diz: /não prova trabalho/, prepara: () => comConfirmacao("2026-12-21T05:00:00Z", { bits: 0xff00ffff }) },
  { nome: "12: carimbada tarde, com o passado já reescrito", regras: ["12"], diz: /passado reescrito/, ancora: "invalida", prepara: () => comConfirmacao("2026-12-28T03:00:01Z") },
  { nome: "12: bloco anterior à âncora", regras: ["12"], diz: /anterior à âncora/, prepara: () => comConfirmacao("2026-12-21T00:54:59Z") },
  { nome: "12: altura que a prova não tem", regras: ["12"], semCarimbo: true, muda: (l) => { doJogador(l, "ancora_confirmada", 0).dados.altura++; } },
  { nome: "12: bloco de outra raiz", regras: ["12"], diz: /raiz de Merkle/, semCarimbo: true, muda: (l) => { doJogador(l, "ancora_confirmada", 0).dados.cabecalho = outroBloco(); } },
  { nome: "12: confirmação de outro dia", regras: ["12"], muda: (l) => { doJogador(l, "ancora_confirmada", 0).dados.dia = "2026-12-19"; } },
  { nome: "12: confirmação de âncora que não existe", regras: ["12"], semCarimbo: true, muda: (l) => { doJogador(l, "ancora_confirmada", 0).dados.ancora_seq = 3; } },
  { nome: "12: pendente há mais de 7 dias", regras: ["12"], diz: /mais de 7 dias/, prepara: () => { const g = comeco(); g.ancorar("2026-12-20"); return g.linhas; }, opcoes: (l) => ({ agora: mais(l, 7 * DIA + 1) }) },
  { nome: "12: pedido sem âncora nenhuma, 30 h depois do protocolo", regras: ["12"], diz: /linha 3 sem âncora/, prepara: () => {
    const g = comeco(); g.relogio = Date.parse(g.linhas[2].criado_em) + 30 * 3600 * 1000; g.abrir("j_a"); return g.linhas; } },
  { nome: "12: pedido com linha descoberta há mais de 30 h depois da última âncora", regras: ["12"], prepara: () => {
    const g = comeco(); const ancora = g.ancorar("2026-12-20"); g.relogio = Date.parse(ancora.criado_em) + 30 * 3600 * 1000; g.abrir("j_a"); return g.linhas; } },

  { nome: "13: par vencido sem revelação", regras: ["13"], prepara: () => comeco().linhas, opcoes: (l) => ({ agora: mais(l, 8 * DIA + 1) }) },
  { nome: "13: par parado usado depois do prazo", regras: ["13"], prepara: () => {
    const g = comeco(); g.relogio += 8 * DIA * 1000 - 1000; g.ancorar("2026-12-28"); g.abrir("j_a"); g.revelar("j_a"); return g.linhas; } },

  { nome: "14: EV mentido", regras: ["14"], diz: /ev_bps diz/, prepara: () => comTabelaNova({ mudanca: { "sv03.5-003": 1700 }, por: { ev_bps: 21818 }, usaNova: true }) },
  { nome: "14: EV mentido para deixar entrar", regras: ["14"], diz: /tinha de ser freada/, estado: "nao_confere",
    prepara: () => comTabelaNova({ mudanca: { "sv03.5-199": 100000 }, por: { ev_bps: 21817, resultado: "entra", motivo: "dentro_do_limite" }, usaNova: true }) },
  { nome: "14: EV-alvo que não é o da tabela", regras: ["14"], diz: /ev_alvo_bps/, prepara: () => comTabelaNova({ por: { ev_alvo_bps: 21820 }, usaNova: true }) },
  { nome: "14: freada indevida", regras: ["14"], diz: /freada indevida/, prepara: () => comTabelaNova({ por: { resultado: "freada", motivo: "ev_fora_do_limite" } }) },
  { nome: "14: conferência cedo demais não deixa entrar", regras: ["14", "6"], prepara: () => comTabelaNova({ hora: "13:59:59", usaNova: true }) },
  { nome: "14: conferência depois de a tabela valer", regras: ["14"], prepara: () => comTabelaNova({ hora: "15:00:00" }) },
  { nome: "14: duas conferências da mesma versão", regras: ["14"], diz: /já tinha sido conferida/, prepara: () => comTabelaNova({ vezes: 2, usaNova: true }) },
  { nome: "14: conferência de outra tabela", regras: ["14"], prepara: () => comTabelaNova({ por: { tabela_hash: "c".repeat(64) } }) },
  { nome: "14: conferência de versão que não existe", regras: ["14"], prepara: () => comTabelaNova({ por: { versao: 9 } }) },
  { nome: "14: preço de carta que não está na tabela", regras: ["14"], diz: /exatamente as cartas/, prepara: () => comTabelaNova({ por: { precos: { x: 1 } }, usaNova: true }) },
  { nome: "14: sem leitura com preço inventado", regras: ["14"], diz: /preço dela não é o da tabela/, prepara: () => comTabelaNova({ mudanca: { "sv03.5-003": 1600 }, por: { sem_leitura: ["sv03.5-003"] }, usaNova: true }) },
  { nome: "14: mais de um quinto sem leitura não pode entrar", regras: ["14"], diz: /um quinto/, prepara: () => comTabelaNova({ por: { sem_leitura: ["sv03.5-003"] }, usaNova: true }) },
  { nome: "14: sem_leitura que deixa entrar", regras: ["14"], prepara: () => comTabelaNova({ por: { ...SEM_LEITURA, resultado: "entra" }, usaNova: true }) },
  { nome: "15: recompra que não diz o arredondamento", regras: ["15"], muda: (l) => { delete l[onde(l, "recompra", 1)].dados.arredondamento; } },
  { nome: "15: percentual novo pago antes da hora", regras: ["15"], quantos: 1, diz: /a 9000 pontos-base.*versão 2.*publica 8500/, prepara: () => comRecompras({ antes: 9000 }) },
  { nome: "15: percentual velho pago depois da hora", regras: ["15"], quantos: 1, diz: /a 8500 pontos-base.*versão 3.*publica 9000/, prepara: () => comRecompras({ depois: 8500 }) },
  { nome: "15: tabela freada, e a casa paga o percentual dela", regras: ["15"], quantos: 1, diz: /a 9000 pontos-base.*versão 2.*publica 8500/, prepara: () => comRecompras({ freada: true }) },
  { nome: "15: tabela sem conferência, e a casa paga o percentual dela", regras: ["15"], quantos: 1, prepara: () => comRecompras({ semConferencia: true }) },
  { nome: "15: a versão nova esconde o percentual", regras: ["15"], quantos: 1, diz: /não publica recompra_bps/, prepara: () => comRecompras({ nova: undefined }) },
  { nome: "formato: recompra_bps acima de 100%", regras: ["formato"], prepara: () => comRecompras({ nova: 10001 }) },
  { nome: "15: recompra arredondada para cima", regras: ["8"], muda: (l) => { l[onde(l, "recompra", 1)].dados.pago_centavos++; } },
];

const SEM_LEITURA = { resultado: "freada", motivo: "sem_leitura", ev_bps: null, precos: {}, sem_leitura: [], ptax: null };

/** Um jogador compra até o sorteio dar carta cara; nessa hora a casa registra o pedido e se cala. */
function cartaBoa({ revela = false } = {}) {
  const g = comeco();
  g.credito("j_a", 1e6);
  for (;;) {
    const pedido = g.pedir("j_a");
    const a = g.sortear(pedido);
    if (a.dados.valor_centavos < 1000) continue;
    g.linhas.pop(); // a carta boa nunca aparece
    g.pares.get("j_a").aberturas--;
    // o registro continua com outra gente, mais de 15 minutos
    g.relogio += 16 * 60 * 1000;
    g.credito("j_b");
    if (revela) g.revelar("j_a"); // o jogador desconfia e troca de semente
    return encadear(g.linhas);
  }
}

/** Estorno e par_perdido do mesmo par, com uma mudança por cima e a corrente refeita. */
function comPerda(muda) {
  const g = comeco();
  g.estornar(g.pedir("j_a"));
  g.perder("j_a");
  muda(g.linhas);
  return reescrever(g.linhas);
}

/** A casa vê que a próxima carta é boa, estorna e diz que perdeu a semente. */
function fugaDaCartaBoa() {
  for (let i = 0; ; i++) {
    const g = comeco();
    g.trocarPar("j_a");
    g.revelar("j_a");
    g.novoPar("j_a", `tentativa ${i}`);
    const pedido = g.pedir("j_a");
    if (g.sortear(pedido).dados.valor_centavos < 1000) continue;
    g.linhas.pop();
    g.pares.get("j_a").aberturas--;
    g.estornar(pedido);
    g.perder("j_a");
    return g.linhas;
  }
}

/** Dia de tabela nova no protocolo 2, com a conferência que se quiser. */
function comTabelaNova({ mudanca, por, hora = "14:30:00", vezes = 1, trocaAntes = false, trocaOPar = true, usaNova = false }) {
  const g = comeco();
  g.irPara("2026-12-21T02:55:00Z");
  g.ancorar("2026-12-20");
  g.irPara("2026-12-21T09:00:00Z");
  const nova = g.publicar({ ...TABELA_DEMO, versao: 2 }, "2026-12-20", "2026-12-21T15:00:00Z");
  if (trocaAntes) g.trocarPar("j_a");
  g.irPara(`2026-12-21T${hora}Z`);
  for (let i = 0; i < vezes; i++) g.conferir(nova, mudanca, por);
  g.irPara("2026-12-21T15:00:05Z");
  if (usaNova) g.tabela = nova;
  if (trocaOPar) g.trocarPar("j_a");
  g.abrir("j_a");
  g.revelar("j_a");
  return g.linhas;
}

/**
 * Versão 1 antiga, sem percentual; versão 2 publica 85% e vale em 21/12; versão 3 publica `nova` e vale ao meio-dia de 22/12.
 * As duas cartas são compradas com a versão 2: uma volta logo antes do meio-dia, outra ao meio-dia em ponto.
 */
function comRecompras({ antes = 8500, depois = 9000, freada = false, semConferencia = false, ...resto } = {}) {
  const g = comeco();
  g.irPara("2026-12-21T02:55:00Z");
  g.ancorar("2026-12-20");
  g.irPara("2026-12-21T09:00:00Z");
  const v2 = g.publicar({ ...TABELA_DEMO, versao: 2 }, "2026-12-20", "2026-12-21T15:00:00Z", 8500);
  g.irPara("2026-12-21T14:30:00Z");
  g.conferir(v2);
  g.trocarPar("j_a");
  g.irPara("2026-12-21T15:00:00Z");
  g.tabela = v2;
  const [a, b] = [g.abrir("j_a"), g.abrir("j_a")];
  g.revelar("j_a");
  g.irPara("2026-12-22T09:00:00Z");
  const v3 = g.publicar({ ...TABELA_DEMO, versao: 3 }, "2026-12-20", "2026-12-22T15:00:00Z", "nova" in resto ? resto.nova : 9000);
  g.irPara("2026-12-22T14:30:00Z");
  if (!semConferencia) g.conferir(v3, freada ? { "sv03.5-199": 1 } : {});
  g.irPara("2026-12-22T14:59:59Z");
  g.recomprar(a, "2026-12-20", antes);
  g.irPara("2026-12-22T15:00:00Z");
  g.recomprar(b, "2026-12-20", depois);
  return g.linhas;
}

/** Âncora das 02:55Z de 21/12, confirmada num bloco daquela hora. */
function comConfirmacao(blocoEm, opcoes) {
  const g = comeco();
  g.irPara("2026-12-21T02:55:00Z");
  const ancora = g.ancorar("2026-12-20");
  g.irPara("2026-12-28T04:00:00Z");
  g.confirmar(ancora, blocoEm, 929000, opcoes);
  return g.linhas;
}
const outroBloco = () => comConfirmacao("2026-12-21T05:00:00Z").at(-1).dados.cabecalho;

describe("ataques ao protocolo 2", () => {
  for (const caso of ATAQUES) {
    test(caso.nome, async () => {
      let linhas = caso.prepara?.();
      if (!linhas) {
        linhas = copiaNova();
        caso.muda(linhas);
        reescrever(linhas, { carimbar: !caso.semCarimbo });
        if (caso.semCarimbo) recarimbarDepois(linhas);
      }
      const r = await verificar(linhas, caso.opcoes?.(linhas));
      assert.equal(r.ok, false);
      const tudo = JSON.stringify(r.erros, null, 1);
      assert.deepEqual(regras(r), [...caso.regras].sort(), tudo);
      if (caso.quantos) assert.equal(r.totalErros, caso.quantos, tudo);
      if (caso.diz) assert.ok(r.erros.some((e) => caso.diz.test(e.mensagem)), tudo);
      if (caso.estado) assert.ok([...r.aberturas.values()].some((a) => a.estado === caso.estado));
      if (caso.ancora) assert.equal(r.ancorasDiarias[0].estado, caso.ancora);
    });
  }

  /** Mexer só numa âncora não pode estragar a seguinte: a de baixo é carimbada sobre a corrente nova. */
  function recarimbarDepois(linhas) {
    const [primeira, segunda] = linhas.filter((l) => l.tipo === "ancora_diaria");
    const intacta = novo.linhas.find((l) => l.seq === segunda.seq).dados;
    if (segunda.dados.ate_hash !== intacta.ate_hash || segunda.dados.prova !== intacta.prova || segunda.dados.ate_seq !== intacta.ate_seq) return;
    const alvo = linhas[segunda.dados.ate_seq - 1];
    if (alvo.seq <= primeira.seq) return;
    segunda.dados.ate_hash = alvo.hash;
    segunda.dados.prova = provar(alvo.hash).prova;
    encadear(linhas, linhas.indexOf(segunda));
  }
});

describe("o que o protocolo 2 aceita", () => {
  const confere = async (linhas, opcoes) => {
    const r = await verificar(linhas, opcoes);
    assert.deepEqual(r.erros, []);
    return r;
  };

  test("pedido em aberto dentro dos 15 minutos não é erro nem aviso", async () => {
    const linhas = copiaNova();
    const r = await confere(linhas, { agora: new Date(mais(linhas, 15 * 60)) });
    assert.deepEqual([r.contagens.pedidos.abertos, r.avisos.map((a) => a.regra)], [1, ["7"]]); // o 7 é a demonstração do registro de teste
  });

  test("relógio atrasado não perdoa: a última linha já existe", async () => {
    const linhas = cartaBoa();
    assert.deepEqual(regras(await verificar(linhas, { agora: 0 })), ["11"]);
    assert.deepEqual(regras(await verificar(linhas, { agora: NaN })), ["11"]);
  });

  test("desfecho atrasado não é erro, e a tabela é a da hora do pedido", async () => {
    const g = comeco("2026-12-21T03:00:00Z");
    g.irPara("2026-12-21T09:00:00Z");
    const nova = g.publicar({ ...TABELA_DEMO, versao: 2 }, "2026-12-20", "2026-12-21T15:00:00Z");
    g.irPara("2026-12-21T14:30:00Z");
    g.conferir(nova);
    g.trocarPar("j_a");
    g.irPara("2026-12-21T14:59:59Z");
    const pedido = g.pedir("j_a");
    g.relogio += 3600 * 1000;
    g.sortear(pedido); // já depois do meio-dia, com a versão 1
    g.revelar("j_a");
    const r = await confere(g.linhas);
    assert.equal([...r.aberturas.values()][0].versao, 1);
  });

  test("estorno na última linha ainda não é erro", async () => {
    const g = comeco();
    g.abrir("j_a");
    g.estornar(g.pedir("j_a"));
    const r = await confere(g.linhas, { agora: mais(g.linhas, 3600) });
    assert.deepEqual(r.contagens.pedidos, { total: 2, abertos: 0, estornados: 1, semDesfecho: 0 });
  });

  test("par perdido sem nenhuma compra é só aviso, e o seguinte pode ser ativado", async () => {
    const g = comeco();
    g.perder("j_a");
    g.novoPar("j_a");
    g.abrir("j_a");
    g.revelar("j_a");
    const r = await confere(g.linhas);
    assert.deepEqual([r.avisos.map((a) => a.regra), r.contagens.semProva, r.contagens.conferem], [["13"], 0, 1]);
  });

  test("tabela sem conferência: a anterior continua, com aviso", async () => {
    const linhas = comTabelaNova({ vezes: 0 });
    const r = await confere(linhas);
    assert.deepEqual(r.avisos.map((a) => a.regra), ["14"]);
  });

  test("tabela publicada antes do protocolo vale sem conferência; se houver uma, é aviso e não muda nada", async () => {
    for (const freada of [false, true]) {
      const g = new Gerador("2026-12-21T08:00:00Z");
      g.precos("2026-12-20");
      g.publicar(TABELA_DEMO, "2026-12-20");
      g.credito("j_a");
      const nova = g.publicar({ ...TABELA_DEMO, versao: 2 }, "2026-12-20", "2026-12-21T15:00:00Z");
      g.protocolo();
      g.irPara("2026-12-21T14:30:00Z");
      if (freada) g.conferir(nova, { "sv03.5-199": 1 });
      g.irPara("2026-12-21T15:00:00Z");
      g.tabela = nova;
      g.novoPar("j_a");
      g.abrir("j_a");
      g.revelar("j_a");
      assert.deepEqual((await confere(g.linhas)).avisos.map((a) => a.regra), freada ? ["14"] : []);
    }
  });

  test("recompra: 85% até o meio-dia e 90% depois, com a tabela que entra; freada, continua 85%", async () => {
    await confere(comRecompras());
    await confere(comRecompras({ freada: true, depois: 8500 }));
  });

  test("recompra: tabela em vigor sem recompra_bps aceita qualquer percentual, sem aviso", async () => {
    const g = comeco();
    const [a, b] = [g.abrir("j_a"), g.abrir("j_a")];
    g.recomprar(a, "2026-12-20", 8500);
    g.recomprar(b, "2026-12-20", 100);
    assert.deepEqual((await confere(g.linhas)).avisos, []);
  });

  test("recompra: o erro do percentual que sumiu não contamina as aberturas", async () => {
    const r = await verificar(comRecompras({ nova: undefined }));
    assert.ok([...r.aberturas.values()].every((a) => a.estado === "confere"));
  });

  test("tabela freada com razão e tabela freada sem leitura (aviso)", async () => {
    assert.deepEqual((await confere(comTabelaNova({ mudanca: { "sv03.5-199": 1 } }))).avisos, []);
    const r = await confere(comTabelaNova({ por: SEM_LEITURA }));
    assert.match(r.avisos[0].mensagem, /deixou de medir/);
  });

  test("freio na borda: 500 pontos entram, 501 não; até um quinto sem leitura passa", async () => {
    const tabela = { ...TABELA_DEMO, versao: 2, preco_centavos: 10000, linhas: Array.from({ length: 5 }, (_, i) => ({ card_id: `c${i}`, peso: 1, valor_centavos: 10000 })) };
    const borda = async (valor, por) => {
      const g = comeco();
      g.irPara("2026-12-21T09:00:00Z");
      const nova = g.publicar(tabela, "2026-12-20", "2026-12-21T15:00:00Z");
      g.irPara("2026-12-21T14:00:00Z"); // exatamente 60 minutos antes
      const c = g.conferir(nova, { c0: valor }, por);
      await confere(g.linhas);
      return c.dados.resultado;
    };
    assert.equal(await borda(12500), "entra");
    assert.equal(await borda(12505), "freada");
    assert.equal(await borda(7500, { sem_leitura: ["c1"] }), "entra");
    assert.equal(await borda(7495), "freada");
  });

  test("âncora: bordas de 30 h, 7 dias e 2 h", async () => {
    const g = comeco();
    const ancora = g.ancorar("2026-12-20");
    g.relogio = Date.parse(ancora.criado_em) + 30 * 3600 * 1000 - 1000;
    g.abrir("j_a");
    await confere(g.linhas);
    await confere(comConfirmacao("2026-12-21T00:55:00Z"));
    await confere(comConfirmacao("2026-12-28T02:55:00Z"));
    const pendente7 = comeco();
    pendente7.ancorar("2026-12-20");
    await confere(pendente7.linhas, { agora: mais(pendente7.linhas, 7 * DIA) });
  });

  test("prazo: conta do protocolo para par antigo; par só comprometido não vence; revelação atrasada é aviso", async () => {
    const g = new Gerador();
    g.precos("2026-12-20");
    g.tabela = g.publicar(TABELA_DEMO, "2026-12-20");
    g.novoPar("j_a");
    g.relogio += 20 * DIA * 1000;
    const p = g.protocolo();
    g.linha("compromisso_semente", { jogador: "j_b", par: 1, server_seed_hash: "d".repeat(64) });
    const limite = Date.parse(p.criado_em) + 8 * DIA * 1000;
    await confere(structuredClone(g.linhas), { agora: limite });
    const vencido = await verificar(structuredClone(g.linhas), { agora: limite + 1000 });
    assert.deepEqual(vencido.erros.map((e) => [e.seq, e.regra]), [[4, "13"]]);
    g.relogio = limite;
    g.revelar("j_a", "prazo");
    assert.deepEqual((await confere(g.linhas, { agora: limite + 90 * DIA * 1000 })).avisos.map((a) => a.regra), ["13"]);
  });

  test("troca de chave: recibos da chave velha e da nova valem", async () => {
    const g = comeco();
    const velho = compactar(g.recibo(g.abrir("j_a")));
    g.protocolo("casa, chave 2");
    const recente = compactar(g.recibo(g.abrir("j_a")));
    const r = await confere(g.linhas, { recibos: [velho, recente] });
    assert.deepEqual(r.recibos.map((x) => x.confere), [true, true]);
    assert.equal(r.chaves.length, 2);
  });
});

/** Perda honesta: duas aberturas (uma de demonstração), estorno, par_perdido, par novo e mais compras. */
function perdaHonesta() {
  const g = comeco();
  g.abrir("j_a");
  g.abrir("j_a", "sv03.5-199");
  g.estornar(g.pedir("j_a"));
  g.perder("j_a");
  g.novoPar("j_a");
  g.abrir("j_a");
  g.abrir("j_a");
  g.revelar("j_a");
  g.novoPar("j_a");
  g.abrir("j_a");
  return g;
}

test("perda honesta: exatamente 1 erro, e as aberturas do par ficam sem prova", async () => {
  const g = perdaHonesta();
  const perda = g.linhas.find((l) => l.tipo === "par_perdido");
  const r = await verificar(g.linhas, { agora: mais(g.linhas, 7 * DIA), recibos: [g.recibo(g.linhas[perda.seq - 3])] });
  assert.deepEqual(r.erros.map((e) => [e.seq, e.regra]), [[perda.seq, "13"]]);
  assert.match(r.erros[0].mensagem, /2 aberturas e 1 estorno sem prova para sempre/);
  assert.deepEqual([...r.aberturas.values()].map((a) => a.estado), ["sem_prova", "sem_prova", "confere", "confere", "aguardando"]);
  const c = r.contagens;
  assert.deepEqual([c.aberturas, c.recalculadas, c.aguardando, c.semProva, c.forcadas, c.impossiveis], [5, 2, 1, 2, 0, 0]);
  const a = [...r.aberturas.values()][0];
  assert.deepEqual([a.seqPerda, a.revelada, a.etapas.sementeBate, a.etapas.cartaBate, a.problemas.map((p) => p.regra)], [perda.seq, false, null, null, ["13"]]);
  assert.deepEqual([r.recibos[0].confere, r.recibos[0].desfechoSeq], [true, perda.seq - 1]);
});

// ---------------------------------------------------------------------------
// Versão 3: segredo do pedido
// ---------------------------------------------------------------------------

const misto = registroMisto();

/** Começo comum na versão 3: o par foi ativado antes, no protocolo 2, e já tem uma compra v1. */
function comeco3() {
  const g = comeco();
  g.abrir("j_a");
  g.protocolo3();
  return g;
}

/** Horas e minutos depois da última linha, com âncora no caminho para a regra 12 não entrar na conta. */
const esperar = (g, minutos) => { g.relogio += minutos * 60 * 1000 - 1000; };

/** Um pedido fica esquecido 25 h; o par dele fica retido e o jogador segue com outro. */
function pedidoEsquecido() {
  const g = comeco3();
  g.abrir("j_a");
  g.esquecido = g.pedir("j_a");
  g.retido = g.pares.get("j_a");
  g.novoPar("j_a");
  g.abrir("j_a");
  esperar(g, 25 * 60);
  g.credito("j_b"); // a vida segue, e a hora da última linha também
  return g;
}

/** O mesmo pedido, estornado pela casa com um motivo qualquer e, depois, a semente à mostra. */
function trocadaPorDinheiro({ revela = true, motivo = "cancelado_pelo_jogador", chave = outroSegredo } = {}) {
  const g = pedidoEsquecido();
  g.estorno = g.estornar(g.esquecido, motivo);
  if (chave) g.estorno.dados.segredo_cancelamento = chave;
  encadear(g.linhas);
  if (revela) g.revelar("j_a", undefined, g.retido);
  return g;
}

/** A carta que o gerador (a outra implementação) dá para um pedido v2. */
function cartaCerta(g, pedido, par = g.pares.get(pedido.dados.jogador)) {
  const { client_seed, nonce } = pedido.dados;
  return sortearDeOutroJeito(par.semente, g.tabela.tabela, g.tabela.hash, client_seed, nonce, Buffer.from(g.segredo(pedido), "hex"));
}

const V3 = (monta) => () => { const g = comeco3(); monta(g); return encadear(g.linhas); };
const revelado = (minutos) => ({ prepara: V3((g) => { const p = g.pedir("j_a"); esperar(g, 600); g.entregarSegredo(p); }), opcoes: (l) => ({ agora: mais(l, minutos * 60) }) });
const outroSegredo = "5a".repeat(32);

const ATAQUES_V3 = [
  { nome: "protocolo: versão 3 com valor errado", regras: ["protocolo"], diz: /protocolo 3: resultado/, prepara: V3((g) => { g.linhas.at(-1).dados.resultado = "quase"; }) },
  { nome: "protocolo: a versão 3 que nunca foi ao ar não vale", regras: ["protocolo"], quantos: 1, prepara: V3((g) => { const d = g.linhas.at(-1).dados; delete d.resultado; d.prazo_segredo_h = 24; }) },
  { nome: "protocolo: versão 3 sem dizer o sorteio", regras: ["protocolo"], diz: /protocolo 3: sorteio/, prepara: V3((g) => { delete g.linhas.at(-1).dados.sorteio; }) },
  { nome: "protocolo: volta para a versão 2 depois da 3", regras: ["protocolo"], diz: /volta para a versão 2/, prepara: V3((g) => { g.protocolo(); g.abrir("j_a"); }) },
  { nome: "protocolo: volta para a 2 e pedidos v1 de novo", regras: ["16", "protocolo"], prepara: V3((g) => { g.protocolo(); g.comSegredo = false; g.abrir("j_a"); }) },
  { nome: "16: pedido v1 depois da versão 3", regras: ["16"], quantos: 1, diz: /sorteio antigo/, estado: "nao_confere", prepara: V3((g) => { g.comSegredo = false; g.abrir("j_a"); g.revelar("j_a"); }) },
  { nome: "16: pedido v2 antes da versão 3", regras: ["16"], quantos: 1, diz: /antes da linha protocolo de versão 3/, prepara: () => { const g = comeco(); g.comSegredo = true; g.pedir("j_a"); return g.linhas; } },
  { nome: "16: pedido v2 sem compromisso", regras: ["16"], quantos: 1, prepara: V3((g) => { delete g.pedir("j_a").dados.compromisso_pedido; }) },
  { nome: "16: segredo que não bate com o compromisso", regras: ["16"], quantos: 1, diz: /SHA-256 diferente/, estado: "nao_confere", prepara: V3((g) => { g.abrir("j_a").dados.segredo_pedido = outroSegredo; g.revelar("j_a"); }) },
  { nome: "16: segredo trocado antes de a semente aparecer", regras: ["16"], quantos: 1, estado: "nao_confere", prepara: V3((g) => { g.abrir("j_a").dados.segredo_pedido = outroSegredo; }) },
  { nome: "16: abertura v2 sem o segredo", regras: ["16"], quantos: 1, prepara: V3((g) => { delete g.abrir("j_a").dados.segredo_pedido; }) },
  { nome: "16: abertura que se diz v1 para um pedido v2", regras: ["16"], quantos: 1, diz: /se diz v1/, prepara: V3((g) => { delete g.abrir("j_a").dados.protocolo; }) },
  { nome: "16: compromisso repetido pelo jogador", regras: ["16"], quantos: 1, diz: /repetido pelo jogador/, prepara: V3((g) => {
    const a = g.pedir("j_a"); g.sortear(a); const b = g.pedir("j_a"); b.dados.compromisso_pedido = a.dados.compromisso_pedido; g.segredos.set(b.dados.pedido, g.segredos.get(a.dados.pedido)); g.sortear(b); }) },
  { nome: "sorteio: abertura v2 com a carta da fórmula v1", regras: ["sorteio"], quantos: 1, estado: "nao_confere", prepara: cartaDaFormulaVelha },
  { nome: "16: segredo errado em revelacao_pedido", regras: ["16"], quantos: 1, prepara: V3((g) => { const p = g.pedir("j_a"); g.entregarSegredo(p).dados.segredo_pedido = outroSegredo; g.sortear(p); g.revelar("j_a"); }) },
  { nome: "16: segredos diferentes na revelacao_pedido e na abertura", regras: ["16"], quantos: 1, prepara: V3((g) => { const p = g.pedir("j_a"); g.entregarSegredo(p); g.sortear(p).dados.segredo_pedido = outroSegredo; }) },
  { nome: "16: duas revelacao_pedido", regras: ["16"], quantos: 1, diz: /já tinha sido entregue/, prepara: V3((g) => { const p = g.pedir("j_a"); g.entregarSegredo(p); g.entregarSegredo(p); g.sortear(p); }) },
  { nome: "16: revelacao_pedido depois da abertura", regras: ["16"], quantos: 1, diz: /depois do desfecho/, prepara: V3((g) => { const p = g.pedir("j_a"); g.sortear(p); g.entregarSegredo(p); }) },
  { nome: "16: revelacao_pedido de outro jogador", regras: ["16"], quantos: 1, prepara: V3((g) => { const p = g.pedir("j_a"); g.entregarSegredo(p).dados.jogador = "j_b"; g.sortear(p); }) },
  { nome: "16: revelacao_pedido sem pedido", regras: ["16"], quantos: 1, prepara: V3((g) => { const p = g.pedir("j_a"); g.entregarSegredo(p).dados.pedido = "pe_x"; g.sortear(p); }) },
  { nome: "16: recusa sem pedido original", regras: ["16"], quantos: 1, prepara: V3((g) => { const p = g.pedir("j_a"); g.recusar(p).dados.pedido_seq = 1; }) },
  { nome: "16: recusa com outra chave", regras: ["16"], quantos: 1, prepara: V3((g) => { const p = g.pedir("j_a"); g.recusar(p).dados.chave_idempotencia = "outra"; }) },
  { nome: "16: recusa com o mesmo compromisso", regras: ["16"], quantos: 1, prepara: V3((g) => { const p = g.pedir("j_a"); g.recusar(p).dados.compromisso_pedido = p.dados.compromisso_pedido; }) },
  { nome: "16: recusa em nome de outro jogador", regras: ["16"], quantos: 1, prepara: V3((g) => { const p = g.pedir("j_a"); g.recusar(p).dados.jogador = "j_b"; }) },
  { nome: "16: recusa repetida", regras: ["16"], quantos: 1, prepara: V3((g) => { const p = g.pedir("j_a"); g.recusar(p); g.recusar(p); }) },
  { nome: "formato: recusa malformada", regras: ["formato"], quantos: 2, prepara: V3((g) => { const d = g.recusar(g.pedir("j_a")).dados; d.compromisso_pedido = "x"; d.motivo = "porque sim"; }) },
  { nome: "formato: evento da versão 3 antes dela", regras: ["formato"], prepara: () => { const g = comeco(); const p = g.pedir("j_a"); g.recusar(p); g.sortear(p); return g.linhas; } },

  { nome: "11: segredo entregue e nada em 16 minutos", regras: ["11"], quantos: 1, diz: /já sabia a carta/, ...revelado(16) },
  { nome: "11: segredo entregue, a casa se cala e a semente aparece", regras: ["11"], quantos: 2, diz: /já sabia a carta e se calou\. Teria saído a carta/, prepara: V3((g) => { const p = g.pedir("j_a"); g.entregarSegredo(p); esperar(g, 20); g.revelar("j_a"); }) },
  { nome: "11: par revelado com pedido v2 ainda sem segredo", regras: ["11"], quantos: 1, diz: /ainda em aberto/, prepara: V3((g) => { g.pedir("j_a"); g.revelar("j_a"); }) },
  { nome: "11: dois pedidos em aberto no mesmo par", regras: ["11"], quantos: 1, diz: /o par 1 já tinha o pedido/, prepara: V3((g) => { g.pedir("j_a"); g.pedir("j_a"); }) },
  { nome: "11: abertura depois do cancelamento", regras: ["11"], quantos: 1, diz: /já tinha desfecho/, prepara: V3((g) => { const p = g.pedir("j_a"); g.cancelar(p); g.sortear(p); }) },
  { nome: "11: cancelamento depois da abertura", regras: ["11"], quantos: 1, diz: /já tinha desfecho/, prepara: V3((g) => { const p = g.pedir("j_a"); g.sortear(p); g.cancelar(p); }) },
  { nome: "11: cancelamento que devolve menos", regras: ["11"], quantos: 1, diz: /estornou 989/, prepara: V3((g) => { g.cancelar(g.pedir("j_a")).dados.valor_centavos--; }) },
  { nome: "11: semente ilegível desmentida num pedido v2 com o segredo no registro", regras: ["11", "13"], quantos: 2, diz: /mas tinha a semente\. Teria saído a carta/, prepara: V3((g) => { const p = g.pedir("j_a"); g.entregarSegredo(p); g.estornar(p); g.perder("j_a"); g.revelar("j_a"); }) },
  { nome: "11: semente ilegível desmentida num pedido v2 sem o segredo", regras: ["11", "13"], quantos: 2, diz: /com o segredo do pedido, que está com o jogador/, prepara: V3((g) => { g.estornar(g.pedir("j_a")); g.perder("j_a"); g.revelar("j_a"); }) },
  { nome: "4: cancelamento não devolve o nonce", regras: ["4"], prepara: V3((g) => { g.cancelar(g.pedir("j_a")); g.pares.get("j_a").nonce--; g.abrir("j_a"); }) },

  { nome: "17: cancelamento sem a chave", regras: ["17"], quantos: 1, diz: /trocou a carta por dinheiro: falta a chave/, prepara: V3((g) => { delete g.cancelar(g.pedir("j_a")).dados.segredo_cancelamento; }) },
  { nome: "17: cancelamento com a chave errada", regras: ["17"], quantos: 1, diz: /não é a que o pedido prometeu/, prepara: V3((g) => { g.cancelar(g.pedir("j_a")).dados.segredo_cancelamento = outroSegredo; }) },
  { nome: "17: cancelamento com a chave malformada", regras: ["17"], quantos: 1, diz: /falta a chave/, prepara: V3((g) => { g.cancelar(g.pedir("j_a")).dados.segredo_cancelamento = { a: 1 }; }) },
  { nome: "17: cancelamento com a chave de outro pedido", regras: ["17"], quantos: 1, prepara: V3((g) => { const a = g.pedir("j_a"); g.cancelar(a); g.cancelar(g.pedir("j_a")).dados.segredo_cancelamento = g.chaveDeCancelar(a); }) },
  { nome: "17: cancelamento com o segredo do pedido no lugar da chave", regras: ["17"], quantos: 1, prepara: V3((g) => { const p = g.pedir("j_a"); g.cancelar(p).dados.segredo_cancelamento = g.segredo(p); }) },
  { nome: "17: cancelamento depois de revelacao_pedido, com a chave certa", regras: ["17"], quantos: 1, diz: /já estava na linha \d+, e a casa já sabia a carta\. Teria saído a carta sv03\.5-/, prepara: V3((g) => { const p = g.pedir("j_a"); g.entregarSegredo(p); g.cancelar(p); g.revelar("j_a"); }) },
  { nome: "17: cancelamento depois da semente revelada, com a chave certa", regras: ["11", "17"], quantos: 2, diz: /semente do par já tinha sido revelada.*está com o jogador/, prepara: V3((g) => { const p = g.pedir("j_a"); g.revelar("j_a"); g.cancelar(p); }) },
  { nome: "17: as três culpas juntas são um erro só", regras: ["11", "17"], quantos: 2, diz: /prometeu; .*já sabia a carta; a semente do par/, prepara: V3((g) => { const p = g.pedir("j_a"); g.entregarSegredo(p); g.revelar("j_a"); g.cancelar(p).dados.segredo_cancelamento = outroSegredo; }) },
  { nome: "17: estorno pelo motivo da regra antiga", regras: ["17"], quantos: 1, diz: /motivo "segredo_nao_revelado" não existe/, prepara: V3((g) => { const p = g.pedir("j_a"); esperar(g, 25 * 60); g.estornar(p, "segredo_nao_revelado"); }) },
  { nome: "17: estorno por motivo inventado, mesmo com a chave certa, e a carta que sairia", regras: ["17"], quantos: 1, diz: /motivo "manutencao" não existe\. A carta só dá para saber/, prepara: V3((g) => { const p = g.pedir("j_a"); g.cancelar(p).dados.motivo = "manutencao"; g.revelar("j_a"); }) },
  { nome: "17: cancelamento de um pedido v1", regras: ["17"], quantos: 1, diz: /sorteio antigo.*Teria saído/, prepara: () => { const g = comeco(); const p = g.pedir("j_a"); g.protocolo3(); g.estornar(p, "cancelado_pelo_jogador").dados.segredo_cancelamento = outroSegredo; encadear(g.linhas); g.revelar("j_a"); return g.linhas; } },
  { nome: "17: semente ilegível com chave de cancelamento", regras: ["13", "17"], quantos: 2, diz: /culpa a semente, mas traz/, prepara: V3((g) => { const p = g.pedir("j_a"); g.estornar(p).dados.segredo_cancelamento = g.chaveDeCancelar(p); g.perder("j_a"); }) },
  { nome: "11: semente ilegível de um pedido v2 sem o par_perdido", regras: ["11"], quantos: 1, diz: /sem o par_perdido/, prepara: V3((g) => { g.estornar(g.pedir("j_a")); g.credito("j_b"); }) },
  { nome: "formato: cancelamento antes da versão 3", regras: ["formato"], prepara: () => { const g = comeco(); g.comSegredo = false; g.estornar(g.pedir("j_a"), "cancelado_pelo_jogador"); return g.linhas; } },

  { nome: "16: pedido v2 sem compromisso_cancelamento", regras: ["16"], quantos: 1, diz: /sem um compromisso_cancelamento/, prepara: V3((g) => { delete g.pedir("j_a").dados.compromisso_cancelamento; }) },
  { nome: "16: os dois compromissos do pedido são iguais", regras: ["16"], quantos: 1, diz: /igual ao compromisso_pedido/, prepara: V3((g) => { const d = g.pedir("j_a").dados; d.compromisso_cancelamento = d.compromisso_pedido; }) },
  { nome: "16: compromisso_cancelamento repetido", regras: ["16"], quantos: 1, diz: /compromisso_cancelamento repetido/, prepara: V3((g) => { const a = g.abrir("j_a"); const antes = g.linhas.at(-2); assert.equal(antes.seq, a.seq - 1); g.pedir("j_a").dados.compromisso_cancelamento = antes.dados.compromisso_cancelamento; }) },
  { nome: "16: chave de cancelar que já foi o segredo de outro pedido", regras: ["16"], quantos: 1, diz: /compromisso_cancelamento repetido/, prepara: V3((g) => { g.abrir("j_a"); const antes = g.linhas.at(-2); g.pedir("j_a").dados.compromisso_cancelamento = antes.dados.compromisso_pedido; }) },
  { nome: "16: resgate sem a hora do primeiro envio", regras: ["16"], quantos: 1, diz: /sem o campo primeiro_envio_em/, prepara: V3((g) => { const p = g.pedir("j_a"); g.entregarSegredo(p, {}); g.sortear(p); }) },
  { nome: "16: hora do primeiro envio sem dizer que é resgate", regras: ["16"], quantos: 1, prepara: V3((g) => { const p = g.pedir("j_a"); delete g.entregarSegredo(p, { primeiro_envio_em: null }).dados.via; g.sortear(p); }) },
  { nome: "16: primeiro envio antes do pedido", regras: ["16"], quantos: 1, diz: /anterior ao pedido/, prepara: V3((g) => { const p = g.pedir("j_a"); g.entregarSegredo(p, { primeiro_envio_em: g.linhas.at(-2).criado_em }); g.sortear(p); }) },
  { nome: "16: primeiro envio depois da linha", regras: ["16"], quantos: 1, diz: /posterior à própria linha/, prepara: V3((g) => { const p = g.pedir("j_a"); g.entregarSegredo(p, { primeiro_envio_em: "2027-01-01T00:00:00Z" }); g.sortear(p); }) },
  { nome: "formato: primeiro envio ilegível e outra via", regras: ["formato"], quantos: 2, prepara: V3((g) => { const p = g.pedir("j_a"); g.entregarSegredo(p, { primeiro_envio_em: "ontem", via: "telefone" }); g.sortear(p); }) },

  { nome: "3: par seguinte ativado sem pedido em aberto", regras: ["3"], quantos: 1, diz: /não tinha pedido em aberto/, prepara: V3((g) => { g.abrir("j_a"); g.novoPar("j_a"); g.abrir("j_a"); }) },
  { nome: "3: par seguinte ativado com o pedido já cancelado", regras: ["3"], quantos: 1, prepara: V3((g) => { g.cancelar(g.pedir("j_a")); g.novoPar("j_a"); }) },
  { nome: "3: pedido v1 em aberto não retém o par", regras: ["3"], quantos: 1, prepara: () => { const g = comeco(); g.pedir("j_a"); g.protocolo3(); g.novoPar("j_a"); return g.linhas; } },
  { nome: "3: par retido na versão 2 não existe", regras: ["3"], quantos: 1, prepara: () => { const g = comeco(); g.pedir("j_a"); g.novoPar("j_a"); return g.linhas; } },
  { nome: "3: pedido novo em par retido, com o outro ainda em aberto", regras: ["11", "3"], quantos: 2, diz: /ficou retido/, prepara: V3((g) => { g.pedir("j_a"); const p = g.pares.get("j_a"); g.novoPar("j_a"); g.pares.set("j_a", p); g.pedir("j_a"); }) },
  { nome: "3: pedido novo em par retido, depois do desfecho", regras: ["3"], quantos: 1, diz: /ficou retido/, prepara: V3((g) => { const x = g.pedir("j_a"); const p = g.pares.get("j_a"); g.novoPar("j_a"); g.sortear(x); g.pares.set("j_a", p); g.abrir("j_a"); }) },
  { nome: "11: par retido revelado com o pedido em aberto", regras: ["11"], quantos: 1, diz: /ainda em aberto/, prepara: V3((g) => { g.pedir("j_a"); const p = g.pares.get("j_a"); g.novoPar("j_a"); g.revelar("j_a", undefined, p); }) },
  { nome: "13: par retido sem revelação 15 minutos depois do desfecho", regras: ["13"], quantos: 1, diz: /prendia o par 1/, prepara: V3((g) => { const x = g.pedir("j_a"); g.novoPar("j_a"); g.sortear(x); }), opcoes: (l) => ({ agora: mais(l, 901) }) },
  { nome: "13: par retido sem revelação depois do cancelamento", regras: ["13"], quantos: 1, prepara: V3((g) => { const x = g.pedir("j_a"); g.novoPar("j_a"); g.cancelar(x); }), opcoes: (l) => ({ agora: mais(l, 901) }) },
  { nome: "13: 8 dias depois do último desfecho", regras: ["13"], quantos: 1, diz: /mais de 8 dias/, prepara: V3((g) => { const x = g.pedir("j_a"); esperar(g, 6 * 24 * 60); g.sortear(x); }), opcoes: (l) => ({ agora: mais(l, 8 * DIA + 1) }) },
];

/** A casa ignora o segredo e entrega a carta que já sabia antes (só serve quando as duas fórmulas discordam). */
function cartaDaFormulaVelha() {
  const g = comeco3();
  for (;;) {
    const a = g.abrir("j_a");
    const { semente } = g.pares.get("j_a");
    const velha = sortearDeOutroJeito(semente, g.tabela.tabela, g.tabela.hash, a.dados.client_seed, a.dados.nonce);
    if (velha.card_id === a.dados.carta) continue;
    Object.assign(a.dados, { carta: velha.card_id, valor_centavos: velha.valor_centavos });
    encadear(g.linhas);
    g.revelar("j_a");
    return g.linhas;
  }
}

describe("ataques à versão 3", () => {
  for (const caso of ATAQUES_V3) {
    test(caso.nome, async () => {
      const linhas = caso.prepara();
      const r = await verificar(linhas, caso.opcoes?.(linhas));
      const tudo = JSON.stringify(r.erros, null, 1);
      assert.equal(r.ok, false);
      assert.deepEqual(regras(r), caso.regras, tudo);
      if (caso.quantos) assert.equal(r.totalErros, caso.quantos, tudo);
      if (caso.diz) assert.ok(r.erros.some((e) => caso.diz.test(e.mensagem)), tudo);
      if (caso.estado) assert.ok([...r.aberturas.values()].some((a) => a.estado === caso.estado));
    });
  }
});

describe("o que a versão 3 aceita", () => {
  test("registro misto: v1, protocolo 2 e v2 na mesma corrente", async () => {
    const pedidos = misto.linhas.filter((l) => l.tipo === "pedido" && l.dados.protocolo);
    const r = await verificar(structuredClone(misto.linhas));
    assert.deepEqual([r.ok, r.erros, r.avisos.map((a) => a.regra)], [true, [], ["7"]]);
    assert.deepEqual([r.contagens.aberturasPorSorteio, r.contagens.resgates], [{ v1: 11, v2: 7 }, { total: 1, maiorEsperaS: 86401 }]);
    assert.deepEqual([r.contagens.recalculadas, r.contagens.conferem, r.contagens.forcadasRecalculadas], [15, 15, 2]);
    assert.deepEqual([r.cancelamentos.map((c) => c.motivo), r.pedidosAbertos.length], [["cancelado_pelo_jogador"], 1]);
    const antiga = r.aberturas.get(r.segredoDesde + 1); // pedido v1 de antes da linha, abertura depois
    assert.deepEqual([antiga.protocolo, antiga.estado, "segredoBate" in antiga.etapas], ["v1", "confere", false]);
    const nova = r.aberturas.get(r.segredoDesde + 3);
    assert.deepEqual([nova.protocolo, nova.etapas.segredoBate, nova.segredoPedido], ["v2", true, misto.segredo(pedidos[0])]);
    assert.match(nova.mensagem, /^v2:/);
  });

  test("abertura de pedido v1 depois da troca: protocolo v1 escrito ou ausente dá no mesmo", async () => {
    for (const ausente of [false, true]) {
      const g = comeco();
      const pedido = g.pedir("j_a");
      g.protocolo3();
      const a = g.sortear(pedido);
      assert.equal(a.dados.protocolo, "v1");
      if (ausente) delete a.dados.protocolo;
      encadear(g.linhas);
      g.revelar("j_a");
      const r = await verificar(g.linhas);
      assert.deepEqual([r.erros, r.avisos, r.aberturas.get(a.seq).protocolo, r.contagens.conferem], [[], [], "v1", 1]);
    }
  });

  test("a versão 3 pode ser a primeira linha protocolo, e pode trocar de chave", async () => {
    const g = new Gerador();
    g.precos("2026-12-20");
    g.tabela = g.publicar(TABELA_DEMO, "2026-12-20");
    g.protocolo3();
    g.credito("j_a");
    g.novoPar("j_a");
    g.abrir("j_a");
    g.protocolo3("outra chave");
    g.abrir("j_a");
    g.revelar("j_a");
    const r = await verificar(g.linhas);
    assert.deepEqual([r.erros, r.protocoloDesde, r.segredoDesde], [[], 3, 3]);
  });

  test("sem o segredo no registro, o pedido espera quanto for; com ele, 15 minutos em ponto", async () => {
    for (const minutos of [16, 60 * 24 * 60]) {
      const g = comeco3();
      const p = g.pedir("j_a");
      const r = await verificar(g.linhas, { agora: mais(g.linhas, minutos * 60) });
      assert.deepEqual([r.ok, r.erros, r.contagens.pedidos.abertos, r.contagens.pedidos.semDesfecho], [true, [], 1, 0]);
      assert.deepEqual(r.pedidosAbertos, [{ pedidoSeq: p.seq, jogador: "j_a", desde: p.criado_em, haS: minutos * 60, segredoNoRegistro: false }]);
    }
    for (const caso of [revelado(14), revelado(15)]) {
      const linhas = caso.prepara();
      const r = await verificar(linhas, caso.opcoes(linhas));
      assert.deepEqual([r.erros, r.pedidosAbertos[0].segredoNoRegistro], [[], true]);
    }
  });

  test("desfecho atrasado limpa o erro, mesmo dias depois do segredo", async () => {
    const g = comeco3();
    const p = g.pedir("j_a");
    g.entregarSegredo(p);
    esperar(g, 3 * 24 * 60);
    g.sortear(p);
    g.revelar("j_a");
    const r = await verificar(g.linhas);
    assert.deepEqual([r.erros, r.pedidosAbertos, r.contagens.resgates], [[], [], { total: 0, maiorEsperaS: null }]);
  });

  test("cancelamento legítimo: o dinheiro volta, o nonce fica gasto, o par segue e a semente é revelada", async () => {
    const g = comeco3();
    const p = g.pedir("j_a");
    esperar(g, 20 * 60);
    const e = g.cancelar(p);
    g.abrir("j_a");
    g.revelar("j_a");
    // o saldo exato: 20000 - 990 (v1) - 990 (v2), com o cancelado de volta
    g.linha("ajuste", { jogador: "j_a", valor_centavos: -(20000 - 2 * 990), motivo: "teste" });
    const r = await verificar(g.linhas);
    assert.deepEqual([r.ok, r.erros, r.avisos], [true, [], []]);
    assert.deepEqual(r.cancelamentos, [{ pedidoSeq: p.seq, estornoSeq: e.seq, jogador: "j_a", valorCentavos: 990, motivo: "cancelado_pelo_jogador" }]);
    assert.deepEqual([r.pedidos.get(p.seq).cancelado, r.pedidos.get(p.seq).cartaQueSairia, [...r.aberturas.values()].at(-1).nonce], [true, null, 2]);
    g.linha("ajuste", { jogador: "j_a", valor_centavos: -1, motivo: "teste" });
    assert.deepEqual(regras(await verificar(g.linhas)), ["9"]);
  });

  test("par retido: o pedido esquecido sai dias depois pelo resgate, e a semente em até 15 minutos", async () => {
    const g = pedidoEsquecido();
    esperar(g, 20 * 24 * 60); // o prazo de 8 dias não corre para ele; o par em uso é revelado a tempo
    g.linhas.pop();
    g.relogio = Date.parse(g.linhas.at(-1).criado_em);
    g.revelar("j_a");
    esperar(g, 20 * 24 * 60);
    g.entregarSegredo(g.esquecido, { primeiro_envio_em: null });
    const a = g.sortear(g.esquecido);
    g.relogio += 899 * 1000;
    g.revelar("j_a", undefined, g.retido);
    const r = await verificar(g.linhas);
    assert.deepEqual([r.ok, r.erros, r.avisos], [true, [], []]);
    assert.equal(r.aberturas.get(a.seq).estado, "confere");
    assert.deepEqual(r.contagens.resgates, { total: 1, maiorEsperaS: (Date.parse(a.criado_em) - Date.parse(g.esquecido.criado_em)) / 1000 });
  });

  test("par retido revelado tarde é aviso; na borda dos 15 minutos, nada", async () => {
    for (const [segundos, avisos] of [[900, []], [901, ["13"]]]) {
      const g = comeco3();
      const x = g.pedir("j_a");
      const retido = g.pares.get("j_a");
      g.novoPar("j_a");
      g.sortear(x);
      const esperando = await verificar(g.linhas, { agora: mais(g.linhas, 900) });
      assert.deepEqual(esperando.erros, []);
      g.relogio += (segundos - 1) * 1000;
      g.revelar("j_a", undefined, retido);
      const r = await verificar(g.linhas);
      assert.deepEqual([r.erros, r.avisos.map((a) => a.regra)], [[], avisos]);
    }
  });

  test("dois pares retidos ao mesmo tempo, cada um com o seu pedido e o seu fim", async () => {
    const g = comeco3();
    const pedidos = [];
    const pares = [];
    for (let i = 0; i < 2; i++) {
      pedidos.push(g.pedir("j_a"));
      pares.push(g.pares.get("j_a"));
      g.novoPar("j_a");
    }
    g.abrir("j_a");
    esperar(g, 300);
    g.credito("j_b");
    const meio = await verificar(g.linhas);
    assert.deepEqual([meio.erros, meio.pedidosAbertos.map((p) => p.pedidoSeq)], [[], pedidos.map((p) => p.seq)]);
    g.entregarSegredo(pedidos[1], { primeiro_envio_em: pedidos[1].criado_em });
    g.sortear(pedidos[1]);
    g.revelar("j_a", undefined, pares[1]);
    g.cancelar(pedidos[0]);
    g.revelar("j_a", undefined, pares[0]);
    g.revelar("j_a");
    const r = await verificar(g.linhas);
    assert.deepEqual([r.ok, r.erros, r.avisos, r.contagens.conferem], [true, [], [], 3]);
  });

  test("o prazo de 8 dias conta do desfecho, e não corre com pedido em aberto", async () => {
    const g = comeco3();
    const x = g.pedir("j_a");
    assert.deepEqual((await verificar(g.linhas, { agora: mais(g.linhas, 30 * DIA) })).erros, []);
    esperar(g, 7 * 24 * 60);
    g.sortear(x);
    assert.deepEqual((await verificar(g.linhas, { agora: mais(g.linhas, 8 * DIA) })).erros, []);
  });

  test("listas: todo estorno aparece, legítimo ou não, e pedido v1 em aberto não fala de segredo", async () => {
    const g = perdaHonesta();
    g.pedir("j_a");
    const r = await verificar(g.linhas);
    const estorno = g.linhas.find((l) => l.tipo === "estorno");
    assert.deepEqual(r.cancelamentos, [{ pedidoSeq: estorno.seq - 1, estornoSeq: estorno.seq, jogador: "j_a", valorCentavos: 990, motivo: "semente_ilegivel" }]);
    assert.deepEqual([r.pedidosAbertos.length, r.pedidosAbertos[0].segredoNoRegistro, r.pedidosAbertos[0].haS], [1, null, 0]);
    const trocada = await verificar(trocadaPorDinheiro().linhas);
    assert.deepEqual([trocada.cancelamentos.length, trocada.pedidos.get(trocada.cancelamentos[0].pedidoSeq).cancelado], [1, false]);
  });

  test("recusa por chave reusada não mexe em saldo, nonce nem pedido", async () => {
    const g = comeco3();
    const p = g.pedir("j_a");
    g.recusar(p);
    g.sortear(p);
    g.abrir("j_a");
    g.revelar("j_a");
    assert.deepEqual((await verificar(g.linhas)).erros, []);
  });
});

describe("recibo com segredo", () => {
  const com = (g, pedido) => compactar(g.recibo(pedido), g.segredo(pedido));

  test("devida: mais de 15 minutos em aberto, com o segredo na mão. Não é erro, mas não é Confere", async () => {
    const g = pedidoEsquecido();
    const r = await verificar(g.linhas, { recibos: [com(g, g.esquecido), com(g, g.esquecido)] });
    const haS = (Date.parse(g.linhas.at(-1).criado_em) - Date.parse(g.esquecido.criado_em)) / 1000;
    assert.deepEqual([r.ok, r.erros, r.totalErros], [false, [], 0]);
    assert.deepEqual([r.recibos[0].confere, r.recibos[0].estado, r.recibos[0].desfechoSeq, r.recibos[0].haS], [false, "devida", null, haS]);
    assert.deepEqual(r.devidas, [{ pedidoSeq: g.esquecido.seq, jogador: "j_a", desde: g.esquecido.criado_em, haS, precoCentavos: 990,
      carta: null, valorCentavos: null, falta: "semente", assinaturaConferida: true }]);
    assert.match(r.recibos[0].mensagem, /há 1 dia e 1 h e ainda deve a carta/);
    assert.ok(!JSON.stringify([r.recibos, r.devidas, [...r.pedidos]]).includes(g.segredo(g.esquecido)));
  });

  test("devida com a semente já conhecida diz a carta", async () => {
    const g = pedidoEsquecido();
    g.revelar("j_a", undefined, g.retido); // erro da casa: revelou com pedido em aberto
    const r = await verificar(g.linhas, { recibos: [com(g, g.esquecido)] });
    const certa = cartaCerta(g, g.esquecido, g.retido);
    assert.deepEqual([regras(r), r.devidas[0].carta, r.devidas[0].valorCentavos, r.devidas[0].falta], [["11"], certa.card_id, certa.valor_centavos, null]);
  });

  test("em aberto: até 900 s é normal, 901 s é devida; sem o segredo, só informa", async () => {
    const g = comeco3();
    const aberto = g.pedir("j_a");
    const em = async (segundos, recibo) => (await verificar(g.linhas, { recibos: [recibo], agora: mais(g.linhas, segundos) }));
    for (const [segundos, ok, estado] of [[0, true, "em_aberto"], [900, true, "em_aberto"], [901, false, "devida"]]) {
      const r = await em(segundos, com(g, aberto));
      assert.deepEqual([r.ok, r.recibos[0].estado, r.erros], [ok, estado, []]);
    }
    for (const recibo of [compactar(g.recibo(aberto)), compactar(g.recibo(aberto), outroSegredo)]) {
      const r = await em(5 * DIA, recibo);
      assert.deepEqual([r.ok, r.recibos[0].estado, r.recibos[0].confere, r.devidas], [true, "em_aberto", true, []]);
      assert.match(r.recibos[0].mensagem, /há 5 dias/);
    }
    g.sortear(aberto);
    g.revelar("j_a");
    const feito = await verificar(g.linhas, { recibos: [com(g, aberto)] });
    assert.deepEqual([feito.ok, feito.recibos[0].estado], [true, "confere"]);
  });

  test("segredo já no registro: devida até 15 minutos depois dele, e erro da regra 11 daí em diante", async () => {
    const g = pedidoEsquecido();
    g.entregarSegredo(g.esquecido, { primeiro_envio_em: null });
    const recibos = [com(g, g.esquecido)];
    const dentro = await verificar(g.linhas, { recibos, agora: mais(g.linhas, 900) });
    assert.deepEqual([dentro.erros, dentro.recibos[0].estado], [[], "devida"]);
    assert.match(dentro.recibos[0].mensagem, /O segredo já está no registro/);
    const fora = await verificar(g.linhas, { recibos, agora: mais(g.linhas, 901) });
    assert.deepEqual([regras(fora), fora.recibos[0].estado, fora.devidas], [["11", "recibo"], "nao_confere", []]);
  });

  test("cancelado com a chave certa confere, com ou sem o segredo", async () => {
    const g = pedidoEsquecido();
    const e = g.cancelar(g.esquecido);
    g.revelar("j_a", undefined, g.retido);
    const r = await verificar(g.linhas, { recibos: [com(g, g.esquecido), compactar(g.recibo(g.esquecido))] });
    assert.deepEqual([r.ok, r.erros, r.recibos.map((x) => [x.confere, x.estado, x.desfechoSeq])], [true, [], [[true, "cancelado", e.seq], [true, "cancelado", e.seq]]]);
  });

  test("dinheiro no lugar da carta: o recibo acusa e diz a carta que sairia", async () => {
    const certa = (g) => cartaCerta(g, g.esquecido, g.retido).card_id;
    for (const opcoes of [{}, { chave: null }, { motivo: "segredo_nao_revelado", chave: null }, { motivo: "manutencao" }]) {
      const g = trocadaPorDinheiro(opcoes);
      const r = await verificar(g.linhas, { recibos: [com(g, g.esquecido)] });
      assert.deepEqual([regras(r), r.recibos[0].estado], [["17", "recibo"], "nao_confere"]);
      assert.match(r.recibos[0].mensagem, new RegExp(`em vez de entregar a carta\\. Com ele, a carta seria ${certa(g)}`));
    }
    const cedo = trocadaPorDinheiro({ revela: false });
    assert.match((await verificar(cedo.linhas, { recibos: [com(cedo, cedo.esquecido)] })).recibos[0].mensagem, /quando a casa revelar a semente/);
    const perdida = pedidoEsquecido();
    perdida.estornar(perdida.esquecido);
    perdida.perder("j_a", perdida.retido);
    const r = await verificar(perdida.linhas, { recibos: [com(perdida, perdida.esquecido)] });
    assert.deepEqual([regras(r), r.recibos[0].estado], [["13", "recibo"], "nao_confere"]);
    assert.match(r.recibos[0].mensagem, /declarou perdida a semente/);
  });

  test("a casa sorteia com a fórmula velha: o recibo com segredo também acusa", async () => {
    const g = comeco3();
    let pedido;
    let abertura;
    do { pedido = g.pedir("j_a"); abertura = g.sortear(pedido); } while (abertura.dados.carta === "sv03.5-003");
    const recibo = com(g, pedido);
    Object.assign(abertura.dados, { carta: "sv03.5-003", valor_centavos: 1544 });
    encadear(g.linhas);
    g.revelar("j_a");
    const r = await verificar(g.linhas, { recibos: [recibo] });
    assert.deepEqual([regras(r), r.recibos[0].estado], [["recibo", "sorteio"], "nao_confere"]);
    assert.match(r.recibos[0].mensagem, /com o seu segredo/);
  });

  test("formas: quinto campo, objeto e JSON; segredo torto é recibo malformado", async () => {
    const g = pedidoEsquecido();
    const r = await verificar(g.linhas);
    const segredo = g.segredo(g.esquecido);
    const inteiro = { ...g.recibo(g.esquecido), segredo_pedido: segredo };
    for (const forma of [com(g, g.esquecido), com(g, g.esquecido).toUpperCase(), inteiro, JSON.stringify(inteiro), lerRecibo(inteiro)]) {
      assert.equal(lerRecibo(forma).segredo, segredo);
      assert.equal((await conferirRecibo(r, forma)).estado, "devida");
    }
    assert.equal(lerRecibo(g.recibo(g.esquecido)).segredo, null);
    assert.equal(separarRecibos(`${com(g, g.esquecido)}\n${com(g, g.esquecido)}`).length, 2);
    for (const torto of [`${compactar(g.recibo(g.esquecido))}:`, `${compactar(g.recibo(g.esquecido))}:abc`, `${com(g, g.esquecido)}:1`, { ...inteiro, segredo_pedido: 5 }]) {
      assert.equal(lerRecibo(torto), null);
    }
  });

  test("segredo em recibo de pedido v1 é ignorado", async () => {
    const pedido = novo.linhas.find((l) => l.tipo === "pedido");
    const r = await verificar(copiaNova(), { recibos: [compactar(novo.recibo(pedido), outroSegredo)] });
    assert.deepEqual([r.ok, r.recibos[0].estado], [true, "confere"]);
    assert.match(r.recibos[0].mensagem, /foi ignorado/);
  });
});

describe("recibo com a chave de cancelamento", () => {
  const com = (g, pedido) => compactar(g.recibo(pedido), `c${g.chaveDeCancelar(pedido)}`);

  test("devolução devida: mais de 15 minutos em aberto; até lá, normal", async () => {
    const g = comeco3();
    const p = g.pedir("j_a");
    for (const [segundos, ok, confere, estado] of [[0, true, true, "em_aberto"], [900, true, true, "em_aberto"], [901, false, false, "devolucao_devida"]]) {
      const r = await verificar(g.linhas, { recibos: [com(g, p), com(g, p)], agora: mais(g.linhas, segundos) });
      assert.deepEqual([r.ok, r.erros, r.recibos[0].confere, r.recibos[0].estado, r.recibos[0].haS], [ok, [], confere, estado, segundos]);
      assert.deepEqual(r.devidas, ok ? [] : [{ pedidoSeq: p.seq, jogador: "j_a", desde: p.criado_em, haS: 901, precoCentavos: 990,
        carta: null, valorCentavos: null, falta: null, devolucao: true, assinaturaConferida: true }]);
      assert.ok(!JSON.stringify([r.recibos, r.devidas]).includes(g.chaveDeCancelar(p)));
      if (!ok) assert.match(r.recibos[0].mensagem, /há 15 min.*devolver o preço pago, R\$ 9,90\. Peça a devolução na página de resgate/);
    }
  });

  test("cancelado com a chave certa confere; devolvido sem ela, o recibo acusa", async () => {
    const g = pedidoEsquecido();
    g.cancelar(g.esquecido);
    const r = await verificar(g.linhas, { recibos: [com(g, g.esquecido)] });
    assert.deepEqual([r.ok, r.recibos[0].estado, r.recibos[0].confere], [true, "cancelado", true]);
    const ruim = trocadaPorDinheiro();
    const acusado = await verificar(ruim.linhas, { recibos: [com(ruim, ruim.esquecido)] });
    assert.deepEqual([regras(acusado), acusado.recibos[0].estado], [["17", "recibo"], "nao_confere"]);
  });

  test("chave que não é deste pedido, ou em pedido v1: ignorada, com aviso", async () => {
    const g = pedidoEsquecido();
    const v1 = g.linhas.find((l) => l.tipo === "pedido");
    const r = await verificar(g.linhas, { recibos: [`c${outroSegredo}`, `c${g.segredo(g.esquecido)}`].map((c) => compactar(g.recibo(g.esquecido), c)).concat(compactar(g.recibo(v1), `c${outroSegredo}`)) });
    assert.deepEqual([r.ok, r.recibos.map((x) => x.estado), r.devidas], [true, ["em_aberto", "em_aberto", "confere"], []]);
    for (const x of r.recibos) assert.match(x.mensagem, /A chave de cancelamento colada não é a deste pedido e foi ignorada$/);
  });

  test("com o segredo já no registro, não há mais cancelamento; abertura com segredo errado é acusada", async () => {
    const g = pedidoEsquecido();
    g.entregarSegredo(g.esquecido);
    const revelado = await verificar(g.linhas, { recibos: [com(g, g.esquecido)] });
    assert.deepEqual([revelado.ok, revelado.recibos[0].estado], [true, "em_aberto"]);
    assert.match(revelado.recibos[0].mensagem, /não pode mais ser cancelada, e a casa deve a carta/);
    g.sortear(g.esquecido);
    assert.equal((await verificar(g.linhas, { recibos: [com(g, g.esquecido)] })).recibos[0].estado, "confere");
    const falsa = pedidoEsquecido();
    falsa.sortear(falsa.esquecido).dados.segredo_pedido = outroSegredo;
    const r = await verificar(encadear(falsa.linhas), { recibos: [com(falsa, falsa.esquecido)] });
    assert.deepEqual([regras(r), r.recibos[0].estado], [["16", "recibo"], "nao_confere"]);
    // revelação com segredo falso não livra a casa de devolver
    const bloqueio = pedidoEsquecido();
    bloqueio.entregarSegredo(bloqueio.esquecido).dados.segredo_pedido = outroSegredo;
    assert.equal((await verificar(encadear(bloqueio.linhas), { recibos: [com(bloqueio, bloqueio.esquecido)] })).recibos[0].estado, "devolucao_devida");
  });

  test("formas de escrever; as duas chaves juntas são recibo malformado", async () => {
    const g = pedidoEsquecido();
    const r = await verificar(g.linhas);
    const chave = g.chaveDeCancelar(g.esquecido);
    const inteiro = { ...g.recibo(g.esquecido), segredo_cancelamento: chave };
    for (const forma of [com(g, g.esquecido), com(g, g.esquecido).toUpperCase(), inteiro, JSON.stringify(inteiro), lerRecibo(inteiro)]) {
      assert.deepEqual([lerRecibo(forma).cancelamento, lerRecibo(forma).segredo], [chave, null]);
      assert.equal((await conferirRecibo(r, forma)).estado, "devolucao_devida");
    }
    const comecaComC = compactar(g.recibo(g.esquecido), "c".repeat(64)); // 64 caracteres é segredo, mesmo começando com c
    assert.deepEqual([lerRecibo(comecaComC).segredo, lerRecibo(comecaComC).cancelamento], ["c".repeat(64), null]);
    const base = compactar(g.recibo(g.esquecido));
    for (const torto of [`${base}:c`, `${base}:cabc`, `${base}:d${chave}`, `${com(g, g.esquecido)}:${chave}`, { ...inteiro, segredo_pedido: chave }, { ...inteiro, segredo_cancelamento: 5 }]) assert.equal(lerRecibo(torto), null);
  });
});

describe("modo resgate", () => {
  const SEM_REDE = (tarefa) => async () => {
    const original = globalThis.fetch;
    globalThis.fetch = () => { throw new Error("o resgate tentou usar a rede"); };
    try { await tarefa(); } finally { globalThis.fetch = original; }
  };
  const preparar = () => {
    const g = pedidoEsquecido();
    g.texto = g.textoDeResgate(g.esquecido);
    g.semente = g.retido.semente.toString("hex");
    g.certa = cartaCerta(g, g.esquecido, g.retido);
    return g;
  };
  /** Todo resultado passa por aqui: o segredo e a chave de cancelar nunca voltam. */
  const resgatar = async (g, texto, opcoes) => {
    const r = await conferirResgate(typeof texto === "string" ? texto : JSON.stringify(texto), opcoes);
    for (const segredo of [...g.segredos.values(), ...g.cancelamentos.values()]) assert.ok(!JSON.stringify(r).includes(segredo.toString("hex")));
    return r;
  };

  test("só com o texto e a semente, sem registro e sem rede", SEM_REDE(async () => {
    const g = preparar();
    for (const semente of [g.semente, `  ${g.semente.toUpperCase()}\n`, [g.semente], `${outroSegredo}, ${g.semente}`]) {
      const r = await resgatar(g, g.texto, { semente });
      assert.deepEqual([r.problema, r.casa, r.avisos.length], [null, "https://jogo.exemplo", 1]);
      assert.deepEqual(r.compras, [{ pedidoSeq: g.esquecido.seq, estado: "carta", carta: g.certa.card_id, valorCentavos: g.certa.valor_centavos,
        motivos: [], situacaoNoRegistro: null, demonstracao: false, assinaturaConferida: true }]);
    }
  }));

  test("sem a semente, ou com a de outra compra: falta só ela, e a compra continua valendo", SEM_REDE(async () => {
    const g = preparar();
    for (const semente of [undefined, "", outroSegredo, "lixo"]) {
      const { compras: [c], avisos } = await resgatar(g, g.texto, { semente });
      assert.deepEqual([c.estado, c.carta], ["falta_semente", null]);
      assert.match(c.motivos.at(-1), /falta só a semente da casa, e a compra continua valendo/);
      assert.deepEqual([/não é a desta compra/.test(c.motivos[0]), /ilegível/.test(avisos[0])], [semente === outroSegredo, semente === "lixo"]);
    }
  }));

  test("com registro: a chave é a da casa, a situação da compra e a semente achada nele", async () => {
    const g = preparar();
    const antes = await verificar(structuredClone(g.linhas));
    const [devida] = (await resgatar(g, g.texto, { registro: antes })).compras;
    assert.deepEqual([devida.estado, devida.situacaoNoRegistro.estado, devida.situacaoNoRegistro.haS > 900], ["falta_semente", "devida", true]);
    const [comSemente] = (await resgatar(g, g.texto, { registro: antes, semente: g.semente })).compras;
    assert.match(comSemente.situacaoNoRegistro.mensagem, new RegExp(`a carta seria ${g.certa.card_id}`)); // a semente colada também serve ali

    g.entregarSegredo(g.esquecido, { primeiro_envio_em: null });
    const a = g.sortear(g.esquecido);
    g.revelar("j_a", undefined, g.retido);
    for (const registro of [await verificar(g.linhas), g.linhas]) {
      const { compras: [c], avisos } = await resgatar(g, g.texto, { registro });
      assert.deepEqual([c.estado, c.carta, c.situacaoNoRegistro.estado, c.situacaoNoRegistro.desfechoSeq, avisos], ["carta", g.certa.card_id, "confere", a.seq, []]);
    }
    // a carta do registro é outra, e só a semente colada mostra
    const mentira = structuredClone(g.linhas.slice(0, a.seq));
    trocarCarta(mentira.at(-1));
    encadear(mentira, mentira.length - 1);
    const [pega] = (await resgatar(g, g.texto, { registro: await verificar(mentira), semente: g.semente })).compras;
    assert.deepEqual([pega.estado, pega.situacaoNoRegistro.confere], ["carta", false]);

    // registro refeito com outra chave
    const outra = structuredClone(g.linhas);
    for (const l of outra.filter((x) => x.tipo === "protocolo")) l.dados.chave_publica = parDeChaves("outra").publica;
    reescrever(outra);
    const [semChave] = (await resgatar(g, g.texto, { registro: await verificar(outra) })).compras;
    assert.match(semChave.situacaoNoRegistro.mensagem, /não está em nenhuma linha protocolo/);
  });

  test("cancelada por quem comprou: a situação diz, e não promete a carta", async () => {
    const g = preparar();
    g.cancelar(g.esquecido);
    const [c] = (await resgatar(g, g.texto, { registro: await verificar(g.linhas) })).compras;
    assert.deepEqual([c.situacaoNoRegistro.estado, c.motivos], ["cancelado", ["falta só a semente da casa"]]);
  });

  const MEXIDAS = {
    "tabela com peso trocado": [/tabela.*SHA-256 dela é outro/, (t) => { Object.values(t.tabelas)[0].linhas[3].peso = 1; }],
    "tabela faltando": [/falta no texto a tabela/, (t) => { t.tabelas = {}; }],
    "tabelas que não são objeto": [/falta no texto a tabela/, (t) => { t.tabelas = [1]; }],
    "segredo de outra compra": [/segredo não é o desta compra/, (t) => { t.compras[0].segredo_pedido = outroSegredo; }],
    "segredo malformado": [/segredo da compra falta ou está malformado/, (t) => { t.compras[0].segredo_pedido = 5; }],
    "linha com o preço mexido": [/linha do pedido foi alterada/, (t) => { t.compras[0].recibo.linha.dados.preco_centavos = 1; }],
    "linha com o nonce mexido e o hash refeito": [/assinatura do recibo não confere/, (t) => { const l = t.compras[0].recibo.linha; l.dados.nonce = 0; const { hash: _, ...resto } = l; l.hash = createHash("sha256").update(canonico(resto)).digest("hex"); }],
    "assinatura mexida": [/assinatura do recibo não confere/, (t) => { const r = t.compras[0].recibo; r.assinatura = `${r.assinatura[0] === "0" ? "1" : "0"}${r.assinatura.slice(1)}`; }],
    "chave de outra pessoa": [/assinatura do recibo não confere/, (t) => { t.compras[0].recibo.chave_publica = parDeChaves("outra").publica; }],
    "assinatura e chave trocadas de lugar": [/recibo está malformado/, (t) => { const r = t.compras[0].recibo; [r.assinatura, r.chave_publica] = [r.chave_publica, r.assinatura]; }],
    "segredo no lugar do recibo": [/não tem o recibo/, (t) => { const c = t.compras[0]; c.recibo = c.segredo_pedido; }],
    "compra que é um texto": [/não tem o recibo/, (t) => { t.compras[0] = "oi"; }],
    "compra nula": [/não tem o recibo/, (t) => { t.compras[0] = null; }],
    "dados que não são objeto": [/incompleta ou com campo inválido/, (t) => { t.compras[0].recibo.linha.dados = [null]; }],
  };
  for (const [nome, [diz, muda]] of Object.entries(MEXIDAS)) {
    test(`mexido: ${nome}`, async () => {
      const g = preparar();
      muda(g.texto);
      const { problema, compras: [c] } = await resgatar(g, g.texto, { semente: g.semente });
      assert.deepEqual([problema, c.estado, c.carta, c.valorCentavos], [null, "invalido", null, null]);
      assert.ok(c.motivos.some((m) => diz.test(m)), JSON.stringify(c.motivos));
    });
  }

  test("tabela de outro pacote, assinada assim pela casa, não serve", async () => {
    const g = comeco3();
    const p = g.pedir("j_a");
    p.dados.pacote_id = "outro-pacote";
    encadear(g.linhas);
    const [c] = (await resgatar(g, g.textoDeResgate(p), { semente: g.pares.get("j_a").semente.toString("hex") })).compras;
    assert.deepEqual([c.estado, /outro pacote/.test(c.motivos[0])], ["invalido", true]);
  });

  test("linha que não é pedido, pedido v1 e demonstração", async () => {
    const g = comeco3();
    const v1 = g.linhas.find((l) => l.tipo === "pedido");
    const forcado = g.pedir("j_a", "sv03.5-199");
    const texto = g.textoDeResgate(forcado, forcado, forcado);
    texto.compras[0].recibo = g.recibo(g.linhas[0]);
    texto.compras[1].recibo = g.recibo(v1);
    const { compras } = await resgatar(g, texto, { semente: g.pares.get("j_a").semente.toString("hex") });
    assert.match(compras[0].motivos[0], /não é a de um pedido/);
    assert.match(compras[1].motivos[0], /sorteio antigo/);
    assert.deepEqual([compras[2].estado, compras[2].demonstracao, compras[2].carta], ["carta", true, cartaCerta(g, forcado).card_id]);
    assert.match(compras[2].motivos[0], /a casa trapaceou/);
  });

  test("várias compras, uma estragada: cada uma tem a sua resposta", async () => {
    const pedidos = misto.linhas.filter((l) => l.tipo === "pedido" && l.dados.protocolo);
    const texto = misto.textoDeResgate(...pedidos);
    texto.compras[1].segredo_pedido = outroSegredo;
    texto.compras.push({ ...texto.compras[0], primeiro_envio_em: "ontem" });
    const r = await resgatar(misto, texto, { registro: await verificar(structuredClone(misto.linhas)) });
    assert.deepEqual(r.compras.map((c) => c.estado), pedidos.map((_, i) => (i === 1 ? "invalido" : i === pedidos.length - 1 ? "falta_semente" : "carta")).concat("carta"));
    assert.match(r.compras.at(-1).motivos[0], /não muda a conta/);
    for (const c of r.compras.filter((x) => x.estado === "carta" && x.situacaoNoRegistro.estado !== "cancelado")) {
      assert.equal(misto.linhas[c.situacaoNoRegistro.desfechoSeq - 1].dados.carta_sorteada ?? misto.linhas[c.situacaoNoRegistro.desfechoSeq - 1].dados.carta, c.carta);
    }
  });

  test("texto que não serve: uma mensagem clara, sem repetir pedaço dele", async () => {
    const g = preparar();
    const inteiro = JSON.stringify(g.texto);
    const casos = [
      ["", /vazio/], ["  \n", /vazio/], ["oi", /não é JSON/], [inteiro.slice(0, -40), /cortado/], [compactar(g.recibo(g.esquecido), g.segredo(g.esquecido)), /isto é um recibo/],
      [JSON.stringify(g.recibo(g.esquecido)), /isto é um recibo/], ["[]", /não é um texto de resgate/], ["null", /não é um texto de resgate/], ["{}", /falta o campo formato/],
      [JSON.stringify({ ...g.texto, formato: "pacotes-de-cartas/resgate/2" }), /versão/], [JSON.stringify({ ...g.texto, compras: {} }), /lista de compras/],
      [JSON.stringify({ ...g.texto, compras: [] }), /nenhuma compra/], [JSON.stringify({ ...g.texto, compras: Array(5001).fill(0) }), /mais de 5000/],
      [" ".repeat(10_000_001), /grande demais/], ["[".repeat(1_000_000), /não é JSON|não é um texto/], [`x${" ".repeat(9_000_000)}x`, /não é JSON/],
    ];
    for (const [texto, diz] of casos) {
      const inicio = performance.now();
      const r = await resgatar(g, texto);
      assert.match(r.problema, diz);
      assert.deepEqual(r.compras, []);
      assert.ok(performance.now() - inicio < 2000, String(diz));
    }
    for (const lixo of [undefined, null, 3, [], new Map()]) assert.ok((await conferirResgate(lixo)).problema);
    assert.equal((await resgatar(g, `\uFEFF${inteiro}`)).problema, null);
    assert.equal((await conferirResgate(g.texto)).problema, null); // já lido também serve
  });

  test("cada campo trocado por lixo: nunca é exceção, e nunca vira carta por engano", async () => {
    const g = preparar();
    const registro = await verificar(g.linhas);
    const lixos = [null, -1, "\ud800", { a: 1 }, [], 1e300, "", "__proto__", [null], "f".repeat(64), JSON.parse('{"toString":1,"valueOf":1}')];
    const caminhos = [];
    const andar = (o, caminho) => { for (const k of Object.keys(o)) { caminhos.push([...caminho, k]); if (o[k] && typeof o[k] === "object") andar(o[k], [...caminho, k]); } };
    andar(g.texto, []);
    assert.ok(caminhos.length > 40);
    const inofensivos = new Set(["casa", "primeiro_envio_em"]);
    for (const caminho of caminhos) {
      for (const lixo of lixos) {
        const t = structuredClone(g.texto);
        const ultimo = caminho.at(-1);
        const dono = caminho.slice(0, -1).reduce((o, k) => o[k], t);
        dono[ultimo] = lixo;
        const r = await resgatar(g, t, { semente: g.semente, registro });
        if (inofensivos.has(ultimo)) assert.equal(r.compras[0].estado, "carta");
        else assert.ok(r.problema || r.compras.every((c) => c.estado === "invalido"), `${caminho.join(".")} = ${JSON.stringify(lixo)}`);
      }
    }
  });

  test("as duas chaves na mesma compra: inválida, e o texto não é para mostrar a ninguém", async () => {
    for (const [onde, valor] of [["compra", null], ["recibo", null], ["compra", 5]]) {
      const g = preparar();
      const c = g.texto.compras[0];
      (onde === "recibo" ? c.recibo : c).segredo_cancelamento = valor ?? g.chaveDeCancelar(g.esquecido);
      const r = await resgatar(g, g.texto, { semente: g.semente, registro: await verificar(g.linhas) });
      assert.deepEqual([r.compras[0].estado, r.compras[0].carta], ["invalido", null]);
      assert.match(r.compras[0].motivos[0], /só uma das duas.*Não mostre este texto a ninguém/);
      assert.match(r.avisos[0], /^não mostre este texto a ninguém/);
    }
    const g = preparar();
    g.texto.compras[0].segredo_cancelamento = null; // campo vazio não é chave
    assert.equal((await resgatar(g, g.texto, { semente: g.semente })).compras[0].estado, "carta");
  });

  test("compra cancelada: a casa deve devolver o preço, sem tabela, semente, registro nem rede", SEM_REDE(async () => {
    const g = preparar();
    const texto = g.textoDeCancelamento(g.esquecido);
    for (const muda of [() => {}, (x) => { delete x.tabelas; }, (x) => { x.compras[0].primeiro_envio_em = g.esquecido.criado_em; }]) {
      muda(texto);
      const r = await resgatar(g, texto);
      assert.deepEqual([r.problema, r.avisos.length], [null, 1]); // só o de que falta o registro
      assert.deepEqual(r.compras, [{ pedidoSeq: g.esquecido.seq, estado: "devolucao_devida", carta: null, valorCentavos: null,
        motivos: ["a casa deve devolver o preço pago, R$ 9,90"], situacaoNoRegistro: null, demonstracao: false, assinaturaConferida: true, precoCentavos: 990 }]);
    }
  }));

  test("compra cancelada, com registro: devida, devolvida, no prazo e sem volta", async () => {
    const olhar = async (g, opcoes) => {
      const r = await resgatar(g, g.textoDeCancelamento(g.esquecido), { registro: await verificar(encadear(g.linhas), opcoes) });
      assert.deepEqual(r.avisos, []);
      return [r.compras[0].estado, r.compras[0].situacaoNoRegistro.estado, r.compras[0].motivos[0]];
    };
    const g = preparar();
    assert.deepEqual((await olhar(g)).slice(0, 2), ["devolucao_devida", "devolucao_devida"]);
    const e = g.cancelar(g.esquecido);
    assert.deepEqual(await olhar(g), ["devolvida", "cancelado", `a casa já devolveu o preço pago, R$ 9,90, na linha ${e.seq} do registro`]);
    e.dados.valor_centavos = 1; // devolveu menos
    assert.match((await olhar(g)).join(), /^devolucao_devida,cancelado,.*não é essa/);

    const cedo = comeco3();
    cedo.esquecido = cedo.pedir("j_a");
    assert.match((await olhar(cedo)).join(), /^devolucao_devida,em_aberto,.*dentro dos 15 minutos/);

    const comSegredo = preparar();
    comSegredo.entregarSegredo(comSegredo.esquecido);
    assert.match((await olhar(comSegredo)).join(), /^invalido,em_aberto,o segredo desta compra já está no registro/);
    comSegredo.sortear(comSegredo.esquecido);
    assert.match((await olhar(comSegredo)).join(), /^invalido,confere,esta compra já virou carta/);

    const semProva = trocadaPorDinheiro();
    assert.deepEqual((await olhar(semProva)).slice(0, 2), ["devolvida", "nao_confere"]); // o dinheiro voltou, mas a casa não provou o cancelamento
  });

  const MEXIDAS_NO_CANCELAMENTO = {
    "chave de outra compra": [/não é a desta compra/, (t) => { t.compras[0].segredo_cancelamento = outroSegredo; }],
    "o segredo no lugar da chave": [/não é a desta compra/, (t, g) => { t.compras[0].segredo_cancelamento = g.segredo(g.esquecido); }],
    "a chave no lugar do segredo": [/segredo não é o desta compra/, (t) => { const c = t.compras[0]; c.segredo_pedido = c.segredo_cancelamento; delete c.segredo_cancelamento; }],
    "chave malformada": [/chave de cancelamento está malformada/, (t) => { t.compras[0].segredo_cancelamento = "abc"; }],
    "sem chave nenhuma": [/segredo da compra falta/, (t) => { delete t.compras[0].segredo_cancelamento; }],
    "preço mexido": [/linha do pedido foi alterada/, (t) => { t.compras[0].recibo.linha.dados.preco_centavos = 99000; }],
    "assinatura de outra pessoa": [/assinatura do recibo não confere/, (t) => { t.compras[0].recibo.chave_publica = parDeChaves("outra").publica; }],
  };
  for (const [nome, [diz, muda]] of Object.entries(MEXIDAS_NO_CANCELAMENTO)) {
    test(`cancelamento mexido: ${nome}`, async () => {
      const g = preparar();
      const texto = g.textoDeCancelamento(g.esquecido);
      muda(texto, g);
      const [c] = (await resgatar(g, texto, { registro: await verificar(g.linhas) })).compras;
      assert.equal(c.estado, "invalido");
      assert.ok(c.motivos.some((m) => diz.test(m)), JSON.stringify(c.motivos));
    });
  }

  test("ambiente sem Ed25519: refaz a carta, mas diz que não conferiu a assinatura", async () => {
    const original = SubtleCrypto.prototype.importKey;
    SubtleCrypto.prototype.importKey = function importKey(formato, dado, algoritmo, ...resto) {
      if (algoritmo?.name === "Ed25519") return Promise.reject(new DOMException("não sei", "NotSupportedError"));
      return original.call(this, formato, dado, algoritmo, ...resto);
    };
    try {
      const g = preparar();
      const [c] = (await resgatar(g, g.texto, { semente: g.semente })).compras;
      assert.deepEqual([c.estado, c.assinaturaConferida, /não sabe Ed25519/.test(c.motivos[0])], ["carta", false, true]);
    } finally {
      SubtleCrypto.prototype.importKey = original;
    }
  });
});

test("duração para ler", () => {
  assert.deepEqual([0, 40, 60, 899, 3600, 3660, 86400, 90000, 86400 * 3 + 60, NaN, -1].map(duracao),
    ["0 s", "40 s", "1 min", "14 min", "1 h", "1 h e 1 min", "1 dia", "1 dia e 1 h", "3 dias", "tempo desconhecido", "tempo desconhecido"]);
});

test("lote misto de 10.000 aberturas, v1 e v2, sem divergência", async () => {
  const r = await verificarRegistro(registroGrande({ misto: true }));
  assert.deepEqual([r.ok, r.contagens.recalculadas, r.contagens.conferem, r.contagens.aberturasPorSorteio], [true, 10000, 10000, { v1: 5000, v2: 5000 }]);
});

describe("demonstrações à vista", () => {
  const todasForcadas = (versao3) => {
    const g = versao3 ? comeco3() : comeco();
    g.credito("j_a", 1e6);
    const n = 5;
    g.primeira = g.linhas.length + 2; // o pedido vem antes
    for (let i = 0; i < n; i++) g.abrir("j_a", "sv03.5-001");
    g.revelar("j_a");
    return g;
  };

  test("a casa marca toda compra como demonstração: um aviso só, com quantas e desde onde", async () => {
    for (const versao3 of [false, true]) {
      const g = todasForcadas(versao3);
      const r = await verificar(g.linhas);
      assert.deepEqual([r.ok, r.erros, r.avisos.length], [true, [], 1]);
      assert.deepEqual([r.avisos[0].seq, r.avisos[0].regra], [g.primeira, "7"]);
      assert.match(r.avisos[0].mensagem, /^5 aberturas são de demonstração: nelas a carta foi escolhida, não sorteada\. Elas só valem como demonstração$/);
    }
  });

  test("0 forçadas, 0 avisos; e o aviso não some atrás de outros 200", async () => {
    const g = comeco3();
    g.abrir("j_a");
    g.revelar("j_a");
    assert.deepEqual((await verificar(g.linhas)).avisos, []);
    const cheio = todasForcadas(false);
    for (let i = 0; i < 250; i++) cheio.linha("credito_teste", { jogador: "j_b", valor_centavos: 1, extra: i });
    const r = await verificar(cheio.linhas);
    assert.deepEqual([r.totalAvisos, r.avisos.length, r.avisos[0].regra], [251, 200, "7"]);
  });

  test("recibo de pedido com forcar e de abertura forçada diz que é demonstração", async () => {
    const g = comeco3();
    const normal = g.abrir("j_a");
    const forcada = g.abrir("j_a", "sv03.5-001");
    const pedido = g.linhas.at(-2);
    const aberto = g.pedir("j_a", "sv03.5-002");
    const r = await verificar(g.linhas, { recibos: [normal, g.linhas[normal.seq - 2], forcada, pedido, aberto].map((l) => g.recibo(l)) });
    assert.equal(r.ok, true);
    assert.deepEqual(r.recibos.map((x) => x.demonstracao), [false, false, true, true, true]);
    for (const x of r.recibos) assert.equal(/a carta é escolhida, não sorteada\. Se você não pediu demonstração, a casa trapaceou$/.test(x.mensagem), x.demonstracao);
  });
});

describe("recibos", () => {
  const pedidos = novo.linhas.filter((l) => l.tipo === "pedido");
  const recibo = novo.recibo(pedidos[3]);

  test("a casa apaga o pedido, refaz a corrente inteira e o recibo acusa", async () => {
    const linhas = copiaNova();
    const aberto = linhas.at(-1); // o pedido em aberto, com a carta que a casa não quer entregar
    const guardado = compactar(novo.recibo(aberto));
    linhas.pop();
    reescrever(linhas);
    assert.equal((await verificar(structuredClone(linhas))).ok, true); // sem o recibo, nada aparece
    const cortado = await verificar(structuredClone(linhas), { recibos: [guardado] });
    assert.deepEqual([regras(cortado), cortado.recibos[0].confere], [["recibo"], false]);
    assert.match(cortado.recibos[0].mensagem, /foi apagada/);
    // e se outra linha tomar o lugar dela
    linhas.push(structuredClone(aberto));
    linhas.at(-1).tipo = "credito_teste";
    linhas.at(-1).dados = { jogador: "j_a", valor_centavos: 1 };
    encadear(linhas, linhas.length - 1);
    const trocado = await verificar(linhas, { recibos: [guardado] });
    assert.deepEqual(regras(trocado), ["recibo"]);
    assert.match(trocado.erros[0].mensagem, /foi trocada/);
  });

  test("a casa troca a chave e reescreve", async () => {
    const linhas = copiaNova();
    linhas[onde(linhas, "protocolo")].dados.chave_publica = parDeChaves("chave nova").publica;
    reescrever(linhas);
    assert.equal((await verificar(structuredClone(linhas))).ok, true);
    const r = await verificar(linhas, { recibos: [compactar(recibo)] });
    assert.deepEqual(regras(r), ["recibo"]);
    assert.match(r.erros[0].mensagem, /outra chave/);
  });

  test("pedido sem desfecho: o recibo também acusa", async () => {
    const linhas = copiaNova();
    const r = await verificar(linhas, { recibos: [novo.recibo(linhas.at(-1))], agora: mais(linhas, 3600) });
    assert.deepEqual(regras(r), ["11", "recibo"]);
    assert.match(r.recibos[0].mensagem, /se calou/);
  });

  test("assinatura, conteúdo e formato adulterados não valem", async () => {
    const r = await verificar(copiaNova());
    const partes = compactar(recibo).split(":");
    const semValor = await conferirRecibo(r, [partes[0], partes[1], "0".repeat(128), partes[3]].join(":"));
    assert.deepEqual([semValor.confere, /não prova nada/.test(semValor.mensagem)], [false, true]);
    // recibo de verdade, mas da linha 19: trocar o número não cola
    assert.equal((await conferirRecibo(r, ["19", ...partes.slice(1)].join(":"))).confere, false);
    const mexido = structuredClone(recibo);
    mexido.linha.dados.preco_centavos = 1;
    assert.match((await conferirRecibo(r, mexido)).mensagem, /recibo foi alterado/);
    for (const lixo of [null, 3, "", "a:b:c:d", {}, { linha: null }, { linha: { seq: 1, hash: "x" } }, partes.slice(0, 3).join(":"), "[1]"]) {
      assert.equal(lerRecibo(lixo), null);
      assert.equal((await conferirRecibo(r, lixo)).confere, false);
    }
    assert.equal((await verificar(copiaNova(), { recibos: "lixo" })).totalErros, 1);
  });

  test("formas de escrever o mesmo recibo", async () => {
    const r = await verificar(copiaNova());
    const compacto = compactar(recibo);
    for (const forma of [compacto, ` ${compacto.toUpperCase()} `, recibo, JSON.stringify(recibo), lerRecibo(compacto)]) {
      assert.equal((await conferirRecibo(r, forma)).confere, true);
    }
    assert.equal(separarRecibos(`${compacto}\r\n\n  ${compacto}\n`).length, 2);
    assert.equal(separarRecibos(JSON.stringify([recibo, recibo], null, 2)).length, 2);
    assert.equal(separarRecibos(JSON.stringify(recibo, null, 2)).length, 1);
  });

  test("ambiente sem Ed25519: nunca diz que confere, mas ainda vê a linha trocada", async () => {
    const original = SubtleCrypto.prototype.importKey;
    SubtleCrypto.prototype.importKey = function importKey(formato, dado, algoritmo, ...resto) {
      if (algoritmo?.name === "Ed25519") return Promise.reject(new DOMException("não sei", "NotSupportedError"));
      return original.call(this, formato, dado, algoritmo, ...resto);
    };
    try {
      const r = await verificar(copiaNova(), { recibos: [recibo] });
      assert.deepEqual([r.ok, r.recibos[0].confere, r.avisos.map((a) => a.regra)], [true, null, ["7", "recibo"]]);
      const outro = { ...lerRecibo(recibo), hash: "a".repeat(64), linha: null };
      assert.equal((await conferirRecibo(r, outro)).confere, false);
    } finally {
      SubtleCrypto.prototype.importKey = original;
    }
  });
});

describe("leitor de .ots", () => {
  const amostras = new URL("./amostras/", import.meta.url);
  const temAmostras = existsSync(new URL("hello.ots", amostras));
  const resumo = "ab".repeat(32);
  const ler = (corpo) => lerOts(montarOts(resumo, Buffer.concat(corpo)));

  test("prova antiga de verdade: o ramo com ripemd160 fica sem conclusão, o arquivo se lê", { skip: !temAmostras }, async () => {
    const lido = await lerOts(readFileSync(new URL("hello.ots", amostras)));
    assert.equal(lido.resumo, await sha256Hex(readFileSync(new URL("hello.txt", amostras))));
    assert.deepEqual(lido.atestados, [{ tipo: "bitcoin", mensagem: null, altura: 358391 }]);
  });

  test("três calendários de verdade, pendentes, sozinhos e juntos", { skip: !temAmostras }, async () => {
    const doTexto = await sha256Hex(readFileSync(new URL("t.txt", amostras)));
    const respostas = Object.values(JSON.parse(readFileSync(new URL("t.json", amostras), "utf8"))).map((h) => Buffer.from(h, "hex"));
    // mensagens conferidas com a biblioteca oficial em Python
    const esperados = [];
    for (const resposta of respostas) {
      const { resumo: lido, atestados } = await lerOts(montarOts(doTexto, resposta));
      assert.equal(lido, doTexto);
      assert.equal(atestados.length, 1);
      assert.equal(atestados[0].tipo, "pendente");
      assert.match(atestados[0].endereco, /^https:\/\/(alice|bob|finney)\./);
      esperados.push(atestados[0]);
    }
    const bifurcacao = Buffer.from([0xff]);
    const juntos = await lerOts(montarOts(doTexto, Buffer.concat([bifurcacao, respostas[0], bifurcacao, respostas[1], respostas[2]])));
    assert.deepEqual(juntos.atestados, esperados);
  });

  test("cada operação, contra outra conta", async () => {
    const m = Buffer.from(resumo, "hex");
    const sha1 = createHash("sha1").update(m).digest("hex");
    const casos = [[[0x02], sha1], [[0x08], createHash("sha256").update(m).digest("hex")], [[0xf0, 2, 1, 2], `${resumo}0102`], [[0xf1, 2, 1, 2], `0102${resumo}`],
      [[0xf0, 1, 9, 0xf2], `09${resumo}`], [[0xf3], Buffer.from(resumo).toString("hex")], [[0x03], null], [[0x67, 0x08], null]];
    for (const [operacoes, esperado] of casos) assert.equal((await ler([Buffer.from(operacoes), bitcoin(700000)])).atestados[0].mensagem, esperado);
  });

  test("um ramo sem conclusão não estraga o outro", async () => {
    const { atestados } = await ler([Buffer.from([0xff, 0x03]), bitcoin(1), Buffer.from([0x08]), bitcoin(2)]);
    assert.deepEqual(atestados.map((a) => [a.altura, a.mensagem === null]), [[1, true], [2, false]]);
  });

  test("entrada hostil é recusada depressa", async () => {
    const inicio = performance.now();
    const fim = bitcoin(5);
    const ruins = [
      [], [Buffer.from([0xff])], [Buffer.alloc(300, 0xf2), fim], [Buffer.alloc(60000, 0xf3), fim], [Buffer.alloc(8, 0xf3), fim], [Buffer.from([0x55]), fim],
      [Buffer.from([0xf0, 0]), fim], [Buffer.from([0xf0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]), fim], [fim, Buffer.from([0])],
      [Buffer.from([0xff, 0x08]), fim, Buffer.from([0x08]), fim], [pendente("https://a/?x=<b>")], [bitcoin(2 ** 32)], [Buffer.alloc(70000, 0xf2), fim],
    ];
    for (const corpo of ruins) await assert.rejects(ler(corpo));
    await assert.rejects(lerOts(Buffer.from("texto qualquer")));
    assert.equal((await ler([Buffer.alloc(255, 0xf2), fim])).atestados.length, 1);
    assert.ok(performance.now() - inicio < 2000);
  });

  test("cabeçalho do bloco gênese do Bitcoin", async () => {
    const b = await lerCabecalho("0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c");
    assert.equal(b.hash.toString(16), "19d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f");
    assert.equal(b.raiz, "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a");
    assert.equal(new Date(b.tempo).toISOString(), "2009-01-03T18:15:05.000Z");
    assert.ok(b.alvo === 0xffffn << 208n && b.hash < b.alvo);
    assert.equal(await lerCabecalho("00"), null);
  });
});

describe("dado malformado no protocolo 2", () => {
  test("cada campo trocado por lixo, com a corrente refeita: nunca é exceção", async () => {
    const lixos = [null, -1, 1.5, "\ud800", { a: 1 }, [], 1e300, "", "__proto__", 0, [null], JSON.parse('{"toString":1,"valueOf":1}')];
    let provas = 0;
    const alvos = [novo.linhas, perdaHonesta().linhas, misto.linhas.slice()].flatMap((base) => base.map((l, i) => [base, i]).slice(base.findLastIndex((l) => l.tipo === "protocolo")));
    for (const [base, i] of alvos) {
      for (const [n, campo] of [null, ...Object.keys(base[i].dados)].entries()) {
        for (let k = 0; k < 3; k++) {
          const linhas = structuredClone(base);
          const lixo = lixos[(i + n + 5 * k) % lixos.length];
          if (campo === null) linhas[i].dados = lixo;
          else linhas[i].dados[campo] = lixo;
          try { encadear(linhas, i); } catch { /* texto que não tem forma canônica: fica com o hash velho */ }
          const r = await verificar(linhas, { agora: mais(novo.linhas, 40 * DIA) });
          assert.equal(r.ok, false);
          provas++;
        }
      }
    }
    assert.ok(provas > 1000);
  });

  test("evento novo solto, sem nada antes", async () => {
    const g = new Gerador();
    g.protocolo();
    for (const l of novo.linhas.slice(16)) g.linha(l.tipo, structuredClone(l.dados));
    assert.equal((await verificar(g.linhas)).ok, false);
  });
});

test("15 mil linhas do protocolo 2 em poucos segundos", async () => {
  const linhas = registroGrande({ jogadores: 25, protocolo2: true });
  assert.ok(linhas.length > 15000);
  const inicio = performance.now();
  const r = await verificarRegistro(linhas);
  assert.deepEqual([r.ok, r.contagens.recalculadas], [true, 5000]);
  assert.ok(performance.now() - inicio < 5000);
});

describe("linha de comando", () => {
  const pasta = mkdtempSync(join(tmpdir(), "verificador-"));
  after(() => rmSync(pasta, { recursive: true }));
  const script = fileURLToPath(new URL("./verificar.mjs", import.meta.url));
  const rodar = (...args) => spawnSync(process.execPath, [script, ...args], { encoding: "utf8" });
  const gravar = (nome, conteudo) => { const c = join(pasta, nome); writeFileSync(c, conteudo); return c; };

  test("arquivo: códigos de saída 0, 1 e 2", () => {
    const json = gravar("r.json", JSON.stringify(pequeno));
    const jsonl = gravar("r.jsonl", pequeno.map((l) => JSON.stringify(l)).join("\n"));
    const certo = rodar(json, "--ancora", `5:${pequeno[4].hash}`, "--abertura", "9");
    assert.equal(certo.status, 0, certo.stderr);
    assert.match(certo.stdout, /^Confere/);
    assert.match(certo.stdout, /Abertura 9: Confere/);
    assert.equal(rodar(jsonl).status, 0);
    const saida = JSON.parse(rodar(jsonl, "--json", "--abertura", "9").stdout);
    assert.deepEqual([saida.ok, saida.abertura.estado], [true, "confere"]);

    const ruim = rodar(json, "--ancora", `5:${"0".repeat(64)}`);
    assert.equal(ruim.status, 1);
    assert.match(ruim.stdout, /^Não confere/);
    assert.equal(rodar(json, "--abertura", "1").status, 1);
    for (const args of [[], [json, "--ancora", "lixo"], [json, "--nada"], [join(pasta, "sumiu.json")], [gravar("x.json", "nada")]]) {
      assert.equal(rodar(...args).status, 2, args.join(" "));
    }
  });

  test("recibos: --recibo repetido e --recibos, compacto e JSON", () => {
    const g = registroSemConfirmacao();
    const json = gravar("novo.json", JSON.stringify(g.linhas));
    const pedidos = g.linhas.filter((l) => l.tipo === "pedido").map((l) => g.recibo(l));
    const compactos = gravar("recibos.txt", `${pedidos.map((r) => compactar(r)).join("\n")}\n`);
    const certo = rodar(json, "--recibo", compactar(pedidos[0]), "--recibo", JSON.stringify(pedidos[1]), "--recibos", compactos);
    assert.equal(certo.status, 0, certo.stdout + certo.stderr);
    assert.equal(certo.stdout.match(/Recibo +confere/g).length, 2 + pedidos.length);
    assert.match(certo.stdout, /Pedidos +8: 1 em aberto, 0 estornado\(s\), nenhum sem desfecho/);
    assert.match(certo.stdout, /Âncoras diárias 2: 0 confirmada\(s\) no Bitcoin, 2 pendente\(s\)/);
    assert.equal(rodar(json, "--recibos", gravar("recibos.json", JSON.stringify(pedidos))).status, 0);

    const falso = compactar(assinarRecibo({ ...g.linhas[17], hash: "a".repeat(64) }, g.chaves));
    const ruim = rodar(json, "--recibo", falso);
    assert.equal(ruim.status, 1);
    assert.match(ruim.stdout, /Recibo +NÃO CONFERE: a casa assinou a linha 18 com outro conteúdo/);
    assert.equal(rodar(json, "--recibo", "lixo").status, 2);
    assert.equal(rodar(json, "--recibos", gravar("vazio.txt", "\n")).status, 2);
  });

  test("par perdido: as aberturas aparecem como sem prova", () => {
    const g = perdaHonesta();
    const a = g.linhas.find((l) => l.tipo === "abertura");
    const saida = rodar(gravar("perda.json", JSON.stringify(g.linhas)), "--abertura", String(a.seq));
    assert.equal(saida.status, 1);
    assert.match(saida.stdout, /SEM PROVA +2 \(a casa perdeu a semente/);
    assert.match(saida.stdout, new RegExp(`Abertura ${a.seq}: Sem prova: a casa declarou perdida`));
    assert.match(saida.stdout, /Semente +declarada perdida pela casa na linha/);
  });

  test("recibo com segredo: carta devida sai com 1, e o segredo não aparece na saída", () => {
    const g = pedidoEsquecido();
    const json = gravar("esquecido.json", JSON.stringify(g.linhas));
    const recibos = gravar("com-segredo.txt", compactar(g.recibo(g.esquecido), g.segredo(g.esquecido)));
    const saida = rodar(json, "--recibos", recibos);
    assert.equal(saida.status, 1);
    assert.match(saida.stdout, /^Devida: nenhuma divergência no registro, mas a casa ainda deve a carta de 1 compra/);
    assert.match(saida.stdout, /Recibo +CARTA DEVIDA: .*há 1 dia e 1 h/);
    assert.ok(!saida.stdout.includes(g.segredo(g.esquecido)));
    const emJson = rodar(json, "--recibos", recibos, "--json");
    assert.deepEqual([JSON.parse(emJson.stdout).devidas.length, emJson.stdout.includes(g.segredo(g.esquecido))], [1, false]);
    const torto = rodar(json, "--recibo", `x${compactar(g.recibo(g.esquecido), g.segredo(g.esquecido))}`);
    assert.deepEqual([torto.status, torto.stderr.includes(g.segredo(g.esquecido))], [2, false]);
    const v2 = g.linhas.find((l) => l.tipo === "abertura" && l.dados.protocolo === "v2");
    assert.match(rodar(json, "--abertura", String(v2.seq)).stdout, /Sorteio +v2, com o segredo [0-9a-f]{64} \(é o que o pedido prometeu\)/);
  });

  test("as listas aparecem sempre: em aberto, estornos e resgates", () => {
    const g = pedidoEsquecido();
    const aberto = rodar(gravar("lista-1.json", JSON.stringify(g.linhas)));
    assert.equal(aberto.status, 0);
    assert.match(aberto.stdout, /Pedidos em aberto: 1\n  linha \d+, j_a, desde \S+Z, há 1 dia e 1 h, sem o segredo no registro/);
    assert.match(aberto.stdout, /mais antigo +linha \d+, em aberto há 1 dia e 1 h/);
    assert.match(aberto.stdout, /Cancelamentos e estornos: nenhum/);
    assert.match(aberto.stdout, /Resgates +0\n/);
    g.entregarSegredo(g.esquecido, { primeiro_envio_em: null });
    g.sortear(g.esquecido);
    g.revelar("j_a", undefined, g.retido);
    g.cancelar(g.pedir("j_a"));
    const feito = rodar(gravar("lista-2.json", JSON.stringify(g.linhas)));
    assert.match(feito.stdout, /Pedidos em aberto: nenhum/);
    assert.match(feito.stdout, /Cancelamentos e estornos: 1\n  linha \d+, j_a, R\$ 9,90, pedido \d+: cancelado por quem comprou\n/);
    assert.match(feito.stdout, /Resgates +1, com espera de até 1 dia e 1 h/);
    assert.match(rodar(gravar("lista-3.json", JSON.stringify(trocadaPorDinheiro().linhas))).stdout, /diz que foi cancelado por quem comprou, e NÃO CONFERE/);
  });

  test("devolução devida no recibo e no resgate", () => {
    const g = pedidoEsquecido();
    const chave = g.chaveDeCancelar(g.esquecido);
    const json = gravar("devolucao.json", JSON.stringify(g.linhas));
    const recibos = gravar("com-chave.txt", compactar(g.recibo(g.esquecido), `c${chave}`));
    const texto = gravar("cancelada.txt", JSON.stringify(g.textoDeCancelamento(g.esquecido)));
    const recibo = rodar(json, "--recibos", recibos);
    assert.equal(recibo.status, 1);
    assert.match(recibo.stdout, /^Devida: nenhuma divergência no registro, mas a casa ainda deve devolver o preço de 1 compra\(s\) sua\(s\), R\$ 9,90\./);
    assert.match(recibo.stdout, /Recibo +DEVOLUÇÃO DEVIDA: .*há 1 dia e 1 h/);
    const sozinho = rodar("--resgate", texto);
    assert.equal(sozinho.status, 0, sozinho.stderr);
    assert.match(sozinho.stdout, /DEVOLUÇÃO DEVIDA\n +a casa deve devolver o preço pago, R\$ 9,90\./);
    const comRegistro = rodar(json, "--resgate", texto);
    assert.equal(comRegistro.status, 1);
    g.cancelar(g.esquecido);
    const feito = rodar(gravar("devolvida.json", JSON.stringify(g.linhas)), "--resgate", texto, "--recibos", recibos);
    assert.equal(feito.status, 0);
    assert.match(feito.stdout, /: devolvida\n[\s\S]*Recibo +confere, cancelado/);
    for (const saida of [recibo, sozinho, comRegistro]) assert.ok(!(saida.stdout + saida.stderr).includes(chave));
  });

  test("--resgate: com e sem registro, com e sem semente", () => {
    const g = pedidoEsquecido();
    const texto = gravar("resgate.txt", JSON.stringify(g.textoDeResgate(g.esquecido)));
    const semente = g.retido.semente.toString("hex");
    const certa = cartaCerta(g, g.esquecido, g.retido).card_id;
    const vazou = (saida) => (saida.stdout + saida.stderr).includes(g.segredo(g.esquecido));

    const comSemente = rodar("--resgate", texto, "--semente", semente);
    assert.deepEqual([comSemente.status, vazou(comSemente)], [0, false], comSemente.stderr);
    assert.match(comSemente.stdout, new RegExp(`Compra da linha ${g.esquecido.seq}: CARTA ${certa}, de R\\$ `));
    const sem = rodar("--resgate", texto);
    assert.deepEqual([sem.status, /falta a semente/.test(sem.stdout), /continua valendo/.test(sem.stdout)], [0, true, true]);

    const json = gravar("para-resgate.json", JSON.stringify(g.linhas));
    const devida = rodar(json, "--resgate", texto, "--semente", semente);
    assert.deepEqual([devida.status, vazou(devida)], [1, false]);
    assert.match(devida.stdout, /No registro: CARTA DEVIDA[\s\S]*Confere: nenhuma divergência/);
    const emJson = JSON.parse(rodar(json, "--resgate", texto, "--json").stdout);
    assert.deepEqual([emJson.ok, emJson.resgate.compras[0].estado, emJson.pedidosAbertos.length], [true, "falta_semente", 1]);

    const mexido = g.textoDeResgate(g.esquecido);
    mexido.compras[0].recibo.linha.dados.nonce++;
    assert.equal(rodar("--resgate", gravar("mexido.txt", JSON.stringify(mexido)), "--semente", semente).status, 1);
    const ruim = rodar("--resgate", gravar("cortado.txt", JSON.stringify(mexido).slice(0, -9)));
    assert.deepEqual([ruim.status, /texto de resgate: o texto não é JSON/.test(ruim.stderr), vazou(ruim)], [2, true, false]);
    for (const args of [["--semente", semente], [json, "--semente", semente], ["--resgate", texto, "--semente", "abc"], ["--resgate", texto, "--abertura", "5"], ["--resgate", join(pasta, "sumiu.txt")]]) {
      assert.equal(rodar(...args).status, 2, args.join(" "));
    }
  });

  test("demonstrações aparecem logo abaixo do veredito", () => {
    const linhas = rodar(gravar("demo.json", JSON.stringify(pequeno))).stdout.split("\n");
    assert.match(linhas[0], /^Confere/);
    assert.match(linhas[1], /^Atenção: 1 abertura é de demonstração: nela a carta foi escolhida, não sorteada/);
    const sem = comeco();
    sem.abrir("j_a");
    assert.ok(!rodar(gravar("sem-demo.json", JSON.stringify(sem.linhas))).stdout.includes("Atenção"));
  });

  test("com URL os prazos valem até agora; com arquivo, até a última linha", async () => {
    const g = comeco("2020-01-10T12:00:00Z");
    g.pedir("j_a");
    assert.equal(rodar(gravar("velho.json", JSON.stringify(g.linhas))).status, 0);
    const servidor = createServer((_, res) => res.end(JSON.stringify({ linhas: g.linhas, proximo: null })));
    await new Promise((pronto) => servidor.listen(0, "127.0.0.1", pronto));
    const { execFile } = await import("node:child_process");
    const saida = await new Promise((pronto) => execFile(process.execPath, [script, `http://127.0.0.1:${servidor.address().port}`],
      (erro, stdout) => pronto({ codigo: erro?.code ?? 0, stdout })));
    servidor.close();
    assert.equal(saida.codigo, 1);
    assert.match(saida.stdout, /1 SEM DESFECHO/);
  });

  test("URL: pagina até o fim", async () => {
    const pedidos = [];
    const servidor = createServer((req, res) => {
      const desde = Number(new URL(req.url, "http://x").searchParams.get("desde"));
      pedidos.push(desde);
      const linhas = pequeno.slice(desde - 1, desde + 6);
      const proximo = desde + 7 <= pequeno.length ? desde + 7 : null;
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify({ linhas, proximo }));
    });
    await new Promise((pronto) => servidor.listen(0, "127.0.0.1", pronto));
    // o servidor está neste processo: spawnSync travaria os dois
    const { execFile } = await import("node:child_process");
    const saida = await new Promise((pronto) => execFile(process.execPath, [script, `http://127.0.0.1:${servidor.address().port}/`],
      (erro, stdout) => pronto({ codigo: erro?.code ?? 0, stdout })));
    servidor.close();
    assert.equal(saida.codigo, 0);
    assert.match(saida.stdout, new RegExp(`Linhas +${pequeno.length}`));
    assert.deepEqual(pedidos, [1, 8, 15, 22].filter((d) => d <= pequeno.length));
  });
});

describe("HTML único", () => {
  const pasta = mkdtempSync(join(tmpdir(), "verificador-html-"));
  after(() => rmSync(pasta, { recursive: true }));
  const ler = (nome) => readFileSync(new URL(nome, import.meta.url), "utf8");
  const partes = { html: ler("index.html"), pagina: ler("pagina.js"), nucleo: ler("nucleo.js") };

  test("mesma entrada, mesmos bytes; imprime sha256 e tamanho", () => {
    const [a, b] = ["a.html", "b.html"].map((nome) => {
      const saida = join(pasta, nome);
      const { stdout, status } = spawnSync(process.execPath, [fileURLToPath(new URL("./montar.mjs", import.meta.url)), saida], { encoding: "utf8", cwd: tmpdir() });
      const bytes = readFileSync(saida);
      assert.equal(status, 0);
      assert.equal(stdout, `${createHash("sha256").update(bytes).digest("hex")}  ${bytes.length}\n`);
      return bytes;
    });
    assert.ok(a.equals(b));
    assert.equal(a.toString(), montar());
  });

  test("um script só, com o hash na política, sem nada de fora", () => {
    const html = montar();
    const scripts = [...html.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/g)];
    assert.equal(scripts.length, 1);
    const politica = /http-equiv="Content-Security-Policy" content="([^"]+)"/.exec(html)[1];
    assert.ok(politica.startsWith("default-src 'none'; "));
    assert.ok(politica.includes(`script-src 'sha256-${createHash("sha256").update(scripts[0][1]).digest("base64")}'`));
    assert.ok(!politica.includes("frame-ancestors"));
    assert.ok(!/<(script|link|img|iframe)[^>]+(src|href)="(?!data:)/.test(html));
    assert.ok(!/\bimport\b[^\n]*from|^export /m.test(scripts[0][1]));
    assert.ok(html.includes("Não afiliado às editoras."));
    assert.ok(html.indexOf("Content-Security-Policy") < html.indexOf("<style>"));
  });

  test("recusa entrada que não dá para juntar com segurança", () => {
    assert.throws(() => montar({ ...partes, pagina: 'const x = "</script>";\n' + partes.pagina }));
    assert.throws(() => montar({ ...partes, nucleo: partes.nucleo.replaceAll("export async function verificarRegistro", "async function verificarRegistro") }));
    assert.throws(() => montar({ ...partes, html: partes.html.replace("./pagina.js", "./outra.js") }));
  });

  // Chrome de verdade: a página servida de uma origem, o jogo em outra.
  const PLAYWRIGHT = process.env.PLAYWRIGHT ?? fileURLToPath(new URL("../node_modules/playwright/index.js", import.meta.url));
  test("no Chrome: servidor, arquivo, recibos, âncoras e própria origem", { skip: !existsSync(PLAYWRIGHT) && "sem Playwright" }, async (t) => {
    const { chromium } = (await import(PLAYWRIGHT)).default;
    // só no teste o bloco falso vale; a página montada para publicar exige o trabalho de verdade
    const html = montar({ ...partes, nucleo: partes.nucleo.replace("TRABALHO_MINIMO_BITS = 76", `TRABALHO_MINIMO_BITS = ${TRABALHO_DE_TESTE}`) });
    const g = registroNovo();
    let linhas = g.linhas;
    const json = (res, dado) => { res.setHeader("content-type", "application/json"); res.end(JSON.stringify(dado)); };
    const servir = (porta, { jogo, pagina }) => new Promise((pronto, falha) => {
      const s = createServer((req, res) => {
        const url = new URL(req.url, "http://x");
        if (pagina && url.pathname === "/") { res.setHeader("content-type", "text/html"); return res.end(html); }
        if (pagina && url.pathname === "/moldura") { res.setHeader("content-type", "text/html"); return res.end('<iframe sandbox="allow-scripts allow-same-origin" style="width:400px;height:700px" src="/?abertura=33"></iframe>'); }
        if (jogo) {
          res.setHeader("access-control-allow-origin", "*");
          const cabeca = linhas.at(-1);
          if (url.pathname === "/registro/cabeca") return json(res, { seq: cabeca.seq, hash: cabeca.hash, criado_em: cabeca.criado_em });
          if (url.pathname === "/registro") {
            const desde = Number(url.searchParams.get("desde"));
            return json(res, { linhas: linhas.slice(desde - 1, desde + 19), proximo: desde + 20 <= linhas.length ? desde + 20 : null });
          }
        }
        res.statusCode = 404;
        res.end();
      });
      s.on("error", falha);
      s.listen(porta, "127.0.0.1", () => pronto(s));
    });
    const servidores = [await servir(9110, { jogo: true }), await servir(9111, { pagina: true }), await servir(9112, { jogo: true, pagina: true })];
    const navegador = await chromium.launch({ channel: "chrome" });
    t.after(async () => {
      await navegador.close();
      for (const s of servidores) { s.closeAllConnections(); s.close(); }
    });
    const p = await navegador.newPage({ viewport: { width: 390, height: 800 } });
    // o registro de teste tem datas fixas e termina com um pedido em aberto: com o relógio de verdade, 15 minutos depois ele estaria atrasado
    await p.clock.setFixedTime(Date.parse(linhas.at(-1).criado_em) + 60_000);
    const falhas = [];
    p.on("pageerror", (e) => falhas.push(e.message));
    p.on("console", (m) => { if (/Content Security Policy/.test(m.text())) falhas.push(m.text()); });
    const veredito = async (onde = p) => { await onde.waitForSelector('#veredito[aria-busy="false"]'); return onde.getAttribute("#veredito", "data-estado"); };
    const FORA = "http://127.0.0.1:9111/";
    const JOGO = "servidor=http://127.0.0.1:9110";

    // fora do jogo e sem servidor: pede um
    await p.goto(FORA);
    assert.equal(await veredito(), "sem_registro");
    await p.fill("#servidor", "http://exemplo.com");
    await p.click("#form-servidor button");
    assert.match(await p.textContent("#retorno-servidor"), /https/);
    await p.fill("#servidor", "http://127.0.0.1:9110/");
    await p.click("#form-servidor button");
    await p.waitForSelector('#veredito[data-estado="confere"]');
    assert.match(p.url(), /servidor=/);
    assert.match(await p.textContent("#origem-atual"), /127\.0\.0\.1:9110$/);

    // parâmetros do endereço: abertura, âncora e recibos
    const pedido = g.linhas[31];
    const recibo = compactar(g.recibo(pedido));
    await p.goto(`${FORA}?${JOGO}&abertura=33&ancora=5:${g.linhas[4].hash}&recibo=${recibo}`);
    assert.equal(await veredito(), "confere");
    assert.equal(await p.getAttribute("#ancora-resultado", "data-estado"), "confere");
    assert.equal(await p.getAttribute("#recibo-resultado", "data-estado"), "confere");
    const passos = await p.$$eval(".passos h3", (nos) => nos.map((n) => `${n.textContent}: ${n.nextSibling.textContent}`));
    assert.ok(passos.includes("Pedido registrado antes do sorteio: Certo"));
    const diarias = await p.innerText("#ancoras-diarias");
    assert.match(diarias, /Confirmada[\s\S]*Bloco 929\.000 do Bitcoin/);
    assert.match(diarias, /Pendente[\s\S]*Ainda não prova nada/);
    await p.click('a[href^="?"]:has-text("Ver só o registro inteiro")');
    await p.waitForFunction(() => document.getElementById("abertura").hidden);
    assert.match(p.url(), /servidor=.*ancora=.*recibo=/);

    // vários recibos colados, um deles de linha apagada
    const falso = compactar(assinarRecibo({ ...g.linhas[17], hash: "a".repeat(64) }, g.chaves));
    await p.fill("#texto-recibo", `${recibo}\n${falso}`);
    await p.click("#form-recibo button");
    await p.waitForSelector('#recibo-resultado[data-estado="nao_confere"]');
    assert.equal(await veredito(), "nao_confere");
    assert.equal(await p.locator("#lista-recibos li").count(), 3);

    // guardar em arquivo e ler o arquivo de volta
    await p.goto(`${FORA}?${JOGO}`);
    await veredito();
    const [baixado] = await Promise.all([p.waitForEvent("download"), p.click("#baixar")]);
    const guardado = join(pasta, "registro.json");
    await baixado.saveAs(guardado);
    assert.deepEqual(JSON.parse(readFileSync(guardado, "utf8")), g.linhas);
    await p.goto(FORA);
    await veredito();
    await p.setInputFiles("#arquivo", guardado);
    await p.waitForSelector('#veredito[data-estado="confere"]');
    assert.match(await p.textContent("#origem-atual"), /arquivo registro\.json/);
    await p.evaluate((texto) => {
      const dados = new DataTransfer();
      dados.items.add(new File([texto], "solto.jsonl"));
      dispatchEvent(new DragEvent("drop", { dataTransfer: dados, cancelable: true }));
    }, g.linhas.slice(0, 10).map((l) => JSON.stringify(l)).join("\n"));
    await p.waitForFunction(() => /solto\.jsonl/.test(document.getElementById("origem-atual").textContent));
    await p.waitForSelector("#baixar:not([hidden])");
    assert.match(await p.innerText("#corpo-registro"), /Linhas\s+10/);

    // servida pelo próprio jogo, inclusive num iframe
    await p.goto("http://127.0.0.1:9112/");
    assert.equal(await veredito(), "confere");
    await p.goto("http://127.0.0.1:9112/moldura");
    const moldura = await (await p.waitForSelector("iframe")).contentFrame();
    assert.equal(await veredito(moldura), "confere");
    assert.equal(await moldura.isVisible("#abertura"), true);

    // texto hostil no registro continua texto; e a casa que some com a carta é acusada
    linhas = structuredClone(g.linhas);
    linhas[6].dados.jogador = "<img src=x onerror=alert(1)>";
    linhas.splice(onde(linhas, "abertura", 5, "j_a"), 1);
    reescrever(linhas);
    linhas.push({ ...structuredClone(linhas.at(-1)), seq: linhas.length + 1, tipo: "credito_teste", dados: { jogador: "j_z", valor_centavos: 1 }, criado_em: "2026-12-22T16:00:00Z" });
    encadear(linhas, linhas.length - 1);
    await p.goto(`${FORA}?${JOGO}&abertura=49`);
    assert.equal(await veredito(), "nao_confere");
    assert.match(await p.innerText("#corpo-registro"), /pedido sem abertura nem estorno/);
    assert.equal(await p.locator("main img").count(), 0);

    // par perdido: sem prova, e não "aguardando"
    linhas = perdaHonesta().linhas;
    const semProva = linhas.find((l) => l.tipo === "abertura").seq;
    await p.goto(`${FORA}?${JOGO}&abertura=${semProva}`);
    assert.equal(await veredito(), "sem_prova");
    assert.match(await p.innerText("#veredito"), /Sem prova[\s\S]*A casa disse que perdeu a semente/);
    const selos = await p.$$eval(".passos .selo", (nos) => nos.map((n) => n.textContent));
    assert.deepEqual([selos.filter((x) => x === "Sem prova").length, selos.includes("Falta")], [4, false]);
    assert.match(await p.innerText("#corpo-registro"), /Aberturas sem prova\s+2/);

    // navegador sem Ed25519: o recibo não vira certo
    linhas = g.linhas;
    const velho = await navegador.newPage();
    await velho.addInitScript(() => {
      const original = SubtleCrypto.prototype.importKey;
      SubtleCrypto.prototype.importKey = function importKey(formato, dado, algoritmo, ...resto) {
        return algoritmo?.name === "Ed25519" ? Promise.reject(new DOMException("não sei", "NotSupportedError")) : original.call(this, formato, dado, algoritmo, ...resto);
      };
    });
    await velho.goto(`${FORA}?${JOGO}&recibo=${recibo}`);
    await veredito(velho);
    assert.equal(await velho.getAttribute("#recibo-resultado", "data-estado"), "indefinido");
    assert.match(await velho.innerText("#recibo-resultado"), /não deu para conferir aqui/);
    assert.match(await velho.innerText("#veredito"), /O recibo não deu para conferir aqui/);
    assert.ok(!/Recibo confere/.test(await velho.innerText("body")));

    // sorteio v2: o segredo na explicação, as listas à vista e o veredito de carta devida
    const e = pedidoEsquecido();
    e.revelar("j_a"); // o par em uso; o retido continua secreto
    linhas = e.linhas;
    const segredo = e.segredo(e.esquecido);
    const comSegredo = compactar(e.recibo(e.esquecido), segredo);
    const v2 = linhas.findLast((l) => l.tipo === "abertura" && l.dados.protocolo === "v2");
    // tudo o que o navegador manda: endereço, cabeçalhos e corpo
    const enviados = [];
    navegador.contexts()[0].on("request", (req) => enviados.push(JSON.stringify([req.url(), req.headers(), req.postData()])));
    await p.goto(`${FORA}#${JOGO}&abertura=${v2.seq}`);
    assert.equal(await veredito(), "confere");
    const passosV2 = await p.$$eval(".passos h3", (nos) => nos.map((n) => `${n.textContent}: ${n.nextSibling.textContent}`));
    assert.ok(passosV2.includes("Segredo do seu aparelho: Certo"));
    const listas = await p.innerText("#corpo-registro");
    assert.match(listas, /Pedidos em aberto \(1\)\s+Linha \d+\s+há .+\s+Jogador j_a, desde .* O segredo ainda não está no registro\./);
    assert.match(listas, /Cancelamentos e estornos \(0\)[\s\S]*Resgates \(0\)/);

    await p.goto("about:blank");
    await p.goto(`${FORA}#${JOGO}&ancora=5:${linhas[4].hash}&recibo=${comSegredo}`);
    assert.equal(await veredito(), "devida");
    assert.equal(await p.getAttribute("#recibo-resultado", "data-estado"), "devida");
    assert.match(await p.innerText("#veredito"), /A casa deve uma carta\s+A casa assinou a compra da linha \d+ há .+ e ainda não entregou a carta\. Qual carta é, só dá para saber com a semente da casa\./);
    assert.equal(await p.getAttribute("#ancora-resultado", "data-estado"), "confere");
    await p.click("#corpo-registro summary:has-text('Últimas aberturas')");
    await p.click("#corpo-registro .lista a");
    await p.waitForSelector("#abertura:not([hidden])");
    assert.equal(await veredito(), "devida");
    assert.match(p.url(), /#.*recibo=/);
    assert.ok(!new URL(p.url()).search.includes("recibo"));
    await p.click("#repetir"); // baixa tudo de novo, com o recibo no endereço
    await p.waitForSelector('#veredito[data-estado="devida"]');
    await p.reload();
    assert.equal(await veredito(), "devida");

    // colado na tela
    await p.goto("about:blank");
    await p.goto(`${FORA}?${JOGO}`);
    assert.equal(await veredito(), "confere");
    await p.fill("#texto-recibo", comSegredo);
    await p.click("#form-recibo button");
    await p.waitForSelector('#veredito[data-estado="devida"]');
    assert.ok(!p.url().includes(segredo));
    // na própria origem do jogo, onde o navegador mandaria o endereço inteiro como referência
    await p.goto(`http://127.0.0.1:9112/#recibo=${comSegredo}`);
    assert.equal(await veredito(), "devida");
    assert.ok(enviados.length > 10);
    assert.deepEqual(enviados.filter((x) => x.includes(segredo) || x.includes(e.esquecido.hash)), []);

    // recibo depois do ?: quem chamou assim já mandou, mas a página tira dali
    await p.goto(`${FORA}?${JOGO}&recibo=${comSegredo}`);
    assert.equal(await veredito(), "devida");
    assert.ok(!new URL(p.url()).search.includes("recibo") && p.url().includes("#recibo="));
    // mudar o que vem depois do # vale sem recarregar
    await p.evaluate((seq) => { location.hash = `abertura=${seq}`; }, v2.seq);
    await p.waitForSelector('#veredito[data-estado="confere"]');

    // resgate: sem registro e com a rede cortada; depois, com o registro aberto
    enviados.length = 0; // o passo de cima pôs um recibo depois do ? de propósito
    const textoDeResgate = JSON.stringify(e.textoDeResgate(e.esquecido));
    const certa = cartaCerta(e, e.esquecido, e.retido).card_id;
    await p.goto("about:blank");
    await p.goto(FORA);
    assert.equal(await veredito(), "sem_registro");
    await p.context().setOffline(true);
    await p.fill("#texto-resgate", textoDeResgate);
    await p.click("#form-resgate button");
    await p.waitForSelector('#lista-resgate li[data-estado="aguardando"]');
    assert.match(await p.innerText("#lista-resgate"), /Falta só a semente da casa, e a compra continua valendo\./);
    await p.fill("#semente-resgate", e.retido.semente.toString("hex"));
    await p.click("#form-resgate button");
    await p.waitForSelector('#lista-resgate li[data-estado="confere"]');
    assert.match(await p.innerText("#lista-resgate"), new RegExp(`Compra da linha ${e.esquecido.seq}: a carta é ${certa.replace(".", "\\.")}, de R\\$`));
    assert.match(await p.innerText("#avisos-resgate"), /sem registro/);
    await p.context().setOffline(false);
    await p.click("#origem summary").catch(() => {});
    if (!await p.isVisible("#servidor")) await p.click("#origem summary");
    await p.fill("#servidor", "http://127.0.0.1:9110");
    await p.click("#form-servidor button");
    await p.waitForSelector('#lista-resgate li[data-estado="devida"]');
    assert.match(await p.innerText("#lista-resgate"), /No registro: a casa assinou o pedido[\s\S]*ainda deve a carta/);
    for (const [ruim, diz] of [["oi", /Não deu para ler: o texto não é JSON/], [textoDeResgate.replace('"nonce":2', '"nonce":1'), /1 compra lida, 0 com a carta refeita/]]) {
      await p.fill("#texto-resgate", ruim);
      await p.click("#form-resgate button");
      await p.waitForFunction((t) => new RegExp(t).test(document.getElementById("retorno-resgate").textContent), diz.source);
    }
    assert.equal(await p.getAttribute("#lista-resgate li", "data-estado"), "nao_confere");
    assert.ok(!p.url().includes(segredo) && enviados.length > 0);
    assert.deepEqual(enviados.filter((x) => x.includes(segredo) || x.includes(e.esquecido.hash)), []);
    if (process.env.FOTO) await p.screenshot({ path: process.env.FOTO, fullPage: true });

    // a chave de cancelamento: no recibo e no texto de resgate
    const chaveDele = e.chaveDeCancelar(e.esquecido);
    await p.goto("about:blank");
    await p.goto(`${FORA}?${JOGO}#recibo=${compactar(e.recibo(e.esquecido), `c${chaveDele}`)}`);
    assert.equal(await veredito(), "devolucao_devida");
    assert.match(await p.innerText("#veredito"), /A casa deve uma devolução[\s\S]*você cancelou, e ela ainda não devolveu o preço pago, R\$\s9,90\.[\s\S]*página de resgate/);
    assert.equal(await p.getAttribute("#recibo-resultado", "data-estado"), "devolucao_devida");
    await p.fill("#texto-resgate", JSON.stringify(e.textoDeCancelamento(e.esquecido)));
    await p.click("#form-resgate button");
    await p.waitForSelector('#lista-resgate li[data-estado="devolucao_devida"]');
    assert.match(await p.innerText("#lista-resgate"), /A casa deve devolver o preço pago, R\$ 9,90\./);
    const asDuas = e.textoDeCancelamento(e.esquecido);
    asDuas.compras[0].segredo_pedido = segredo;
    await p.fill("#texto-resgate", JSON.stringify(asDuas));
    await p.click("#form-resgate button");
    await p.waitForSelector('#lista-resgate li[data-estado="nao_confere"]');
    assert.match(await p.innerText("#avisos-resgate"), /não mostre este texto a ninguém/);
    assert.deepEqual(enviados.filter((x) => x.includes(segredo) || x.includes(chaveDele)), []);

    // cancelamento e resgate feitos: as listas mostram, e o recibo do cancelado confere
    e.entregarSegredo(e.esquecido, { primeiro_envio_em: null });
    e.sortear(e.esquecido);
    e.revelar("j_a", undefined, e.retido);
    e.novoPar("j_a");
    const cancelado = e.pedir("j_a");
    e.cancelar(cancelado);
    linhas = e.linhas;
    await p.goto("about:blank");
    await p.goto(`${FORA}?${JOGO}&abertura=${cancelado.seq}#recibo=${compactar(e.recibo(cancelado))}`);
    await veredito();
    assert.match(await p.innerText("#veredito"), /É um pedido cancelado[\s\S]*Quem comprou cancelou/);
    assert.match(await p.innerText("#recibo-resultado"), /Recibo confere, compra cancelada/);
    assert.match(await p.innerText("#cancelamentos"), /\(1\)[\s\S]*R\$\s9,90[\s\S]*Cancelado por quem comprou/);
    assert.match(await p.innerText("#resgates"), /\(1\)[\s\S]*foi de 1 dia e 1 h/);

    // demonstrações: à vista no veredito, sem abrir nada, e no recibo
    const demo = comeco3();
    const pedidoNormal = demo.linhas.find((l) => l.tipo === "pedido");
    demo.abrir("j_a", "sv03.5-001");
    const pedidoForcado = demo.linhas.at(-2);
    linhas = demo.linhas;
    await p.goto("about:blank");
    await p.goto(`${FORA}?${JOGO}#recibo=${compactar(demo.recibo(pedidoNormal))}&recibo=${compactar(demo.recibo(pedidoForcado))}`);
    await veredito();
    assert.ok(await p.isVisible("#veredito .atencao"));
    assert.match(await p.innerText("#veredito"), /1 abertura é de demonstração: nela a carta foi escolhida, não sorteada/);
    assert.match(await p.innerText("#recibo-resultado"), /Se você não pediu demonstração, a casa trapaceou/);
    demo.revelar("j_a");
    await p.goto("about:blank");
    await p.goto(`${FORA}?${JOGO}`);
    assert.equal(await veredito(), "confere");
    assert.match(await p.innerText("#veredito"), /1 sorteio refeito, com a mesma carta, sem contar as demonstrações/);
    linhas = pedidoEsquecido().linhas;
    await p.goto("about:blank");
    await p.goto(`${FORA}?${JOGO}`);
    await veredito();
    assert.equal(await p.locator("#veredito .atencao").count(), 0);

    // servidor fora do ar
    await p.goto(`${FORA}?servidor=http://127.0.0.1:9199`);
    assert.equal(await veredito(), "falha");
    assert.deepEqual(falhas, []);
  });
});
