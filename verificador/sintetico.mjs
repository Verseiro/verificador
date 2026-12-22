// Registros sintéticos para os testes e para medir o tempo.
// O sorteio, a assinatura e as provas .ots daqui são outra implementação, de propósito (node:crypto e BigInt):
// se o núcleo errar, os dois discordam.
//
//   node sintetico.mjs medir                    mede 10.000 aberturas com 50 jogadores, no protocolo antigo, no 2 e misto (v1 e v2)
//   node sintetico.mjs pequeno|novo|misto|grande|grande2|grande3   escreve o registro em JSON na saída
//
// Os blocos do Bitcoin são falsos e de trabalho baixo: só passam com `trabalhoMinimoBits: TRABALHO_DE_TESTE`.
import { createHash, createHmac, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { pathToFileURL } from "node:url";
import { canonico, verificarRegistro } from "./nucleo.js";

const sha = (dado) => createHash("sha256").update(dado).digest("hex");

export const TABELA_DEMO = {
  pacote_id: "pacote-demo", versao: 1, preco_centavos: 990, teto_centavos: 300000,
  linhas: [
    { card_id: "sv03.5-001", peso: 600, valor_centavos: 103 },
    { card_id: "sv03.5-002", peso: 280, valor_centavos: 103 },
    { card_id: "sv03.5-003", peso: 110, valor_centavos: 1544 },
    { card_id: "sv03.5-199", peso: 10, valor_centavos: 189942 },
  ],
};

/** Com `segredo` (Buffer), a fórmula v2. */
export function sortearDeOutroJeito(semente, tabela, tabelaHash, clientSeed, nonce, segredo) {
  const linhas = [...tabela.linhas].sort((a, b) => Buffer.compare(Buffer.from(a.card_id), Buffer.from(b.card_id)));
  const total = linhas.reduce((s, l) => s + BigInt(l.peso), 0n);
  const limite = (1n << 48n) - ((1n << 48n) % total);
  const base = [...(segredo ? ["v2"] : []), clientSeed, nonce, tabela.pacote_id, tabelaHash, ...(segredo ? [segredo.toString("hex")] : [])].join(":");
  for (let k = 0; ; k++) {
    const hex = createHmac("sha256", semente).update(k ? `${base}:${k}` : base).digest("hex");
    for (const [bloco] of hex.slice(0, 60).matchAll(/.{12}/g)) {
      const r = BigInt(`0x${bloco}`);
      if (r >= limite) continue;
      let resto = r % total;
      for (const l of linhas) {
        if (resto < BigInt(l.peso)) return l;
        resto -= BigInt(l.peso);
      }
    }
  }
}

/** Refaz a corrente de `aPartirDe` (posição) até o fim, como faria quem reescreve o registro. */
export function encadear(linhas, aPartirDe = 0, renumerar = false) {
  for (let i = aPartirDe; i < linhas.length; i++) {
    const l = linhas[i];
    if (renumerar) l.seq = i + 1;
    l.hash_anterior = i === 0 ? "0".repeat(64) : linhas[i - 1].hash;
    const { hash: _, ...semHash } = l;
    l.hash = sha(canonico(semHash));
  }
  return linhas;
}

// --- provas OpenTimestamps e blocos falsos ---------------------------------------

export const TRABALHO_DE_TESTE = 8;
const BITS_DE_TESTE = 0x2000ffff; // alvo com o primeiro byte zerado: uns 256 palpites por bloco
const digerir = (dado) => createHash("sha256").update(dado).digest();

function varuint(n) {
  const bytes = [];
  for (; n > 127; n = Math.floor(n / 128)) bytes.push((n % 128) + 128);
  return Buffer.from([...bytes, n]);
}
const varbytes = (dado) => Buffer.concat([varuint(dado.length), dado]);
const atestado = (marca, corpo) => Buffer.concat([Buffer.from([0]), Buffer.from(marca, "hex"), varbytes(corpo)]);
export const pendente = (endereco = "https://calendario.exemplo") => atestado("83dfe30d2ef90c8e", varbytes(Buffer.from(endereco)));
export const bitcoin = (altura) => atestado("0588960d73d71901", varuint(altura));
export const OTS_INICIO = Buffer.concat([Buffer.from("\0OpenTimestamps\0\0Proof\0"), Buffer.from("bf89e2e884e89294", "hex")]);
export const montarOts = (resumoHex, corpo) => Buffer.concat([OTS_INICIO, Buffer.from([1, 8]), Buffer.from(resumoHex, "hex"), corpo]);

/** Prova de um resumo: sempre um calendário pendente e, com `altura`, um ramo que termina na raiz de Merkle de um bloco. */
export function provar(resumoHex, altura) {
  const sal = digerir(`sal ${resumoHex}`).subarray(0, 16);
  const irmao = digerir(`irmão ${resumoHex}`);
  const inicio = Buffer.concat([Buffer.from([0xf0]), varbytes(sal), Buffer.from([0x08])]);
  const folha = digerir(Buffer.concat([Buffer.from(resumoHex, "hex"), sal]));
  if (!altura) return { prova: montarOts(resumoHex, Buffer.concat([inicio, pendente()])).toString("base64") };
  const subida = Buffer.concat([Buffer.from([0xf1]), varbytes(irmao), Buffer.from([0x08, 0x08])]);
  return {
    prova: montarOts(resumoHex, Buffer.concat([inicio, Buffer.from([0xff]), pendente(), subida, bitcoin(altura)])).toString("base64"),
    raiz: digerir(digerir(Buffer.concat([irmao, folha]))),
  };
}

/** Cabeçalho de 80 bytes com trabalho de teste; `semTrabalho` para no primeiro palpite que não serve. */
export function minerar(raiz, tempoMs, { bits = BITS_DE_TESTE, semTrabalho = false } = {}) {
  const bloco = Buffer.alloc(80);
  bloco.writeUInt32LE(0x20000000, 0);
  digerir("bloco anterior").copy(bloco, 4);
  raiz.copy(bloco, 36);
  bloco.writeUInt32LE(tempoMs / 1000, 68);
  bloco.writeUInt32LE(bits, 72);
  for (let n = 0; ; n++) {
    bloco.writeUInt32LE(n, 76);
    if ((digerir(digerir(bloco))[31] === 0) !== semTrabalho) return bloco.toString("hex");
  }
}

export const PROTOCOLO = {
  versao: 2, prazo_desfecho_s: 900, prazo_revelacao_dias: 7, freio_bps: 500, ancora: "opentimestamps", ancora_max_h: 30,
  recompra: "valor_centavos x percentual_bps / 10000, arredondado para baixo ao centavo",
};

export const PROTOCOLO_3 = { ...PROTOCOLO, versao: 3, sorteio: "v2", resultado: "vinculante" };

export function parDeChaves(nome) {
  const pkcs8 = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), digerir(`chave de teste ${nome}`)]);
  const privada = createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" });
  const publica = createPublicKey(privada).export({ format: "der", type: "spki" }).subarray(-32).toString("hex");
  return { privada, publica };
}

/** Recibo completo de uma linha, assinado com a chave dada. */
export function assinarRecibo(linha, { privada, publica }) {
  const texto = `pacotes-de-cartas/v2/linha/${linha.seq}:${linha.hash}`;
  return { linha: structuredClone(linha), assinatura: sign(null, Buffer.from(texto), privada).toString("hex"), chave_publica: publica };
}
export const compactar = (r, segredo) => [r.linha.seq, r.linha.hash, r.assinatura, r.chave_publica, ...(segredo ? [segredo] : [])].join(":");

/**
 * A casa reescrevendo tudo, com capricho: renumera, acerta as citações, refaz a corrente e carimba as âncoras de novo
 * (com o mesmo horário de bloco, o que na vida real custaria minerar). `carimbar` false deixa as provas como estavam.
 */
export function reescrever(linhas, { carimbar = true } = {}) {
  const antigos = linhas.map((l) => l.seq);
  const novoSeq = (ref) => (antigos.includes(ref) ? antigos.indexOf(ref) + 1 : ref);
  linhas.forEach((l, i) => {
    const d = l.dados;
    for (const campo of ["abertura_seq", "pedido_seq", "ancora_seq"]) if (campo in d) d[campo] = novoSeq(d[campo]);
    if (carimbar && l.tipo === "ancora_diaria") {
      d.ate_seq = antigos.findLastIndex((seq, k) => k < i && seq <= d.ate_seq) + 1;
      d.ate_hash = linhas[d.ate_seq - 1].hash;
      d.prova = provar(d.ate_hash).prova;
    }
    if (carimbar && l.tipo === "ancora_confirmada") {
      const { prova, raiz } = provar(linhas[d.ancora_seq - 1].dados.ate_hash, d.altura);
      const tempo = Buffer.from(d.cabecalho, "hex").readUInt32LE(68) * 1000;
      Object.assign(d, { prova, cabecalho: minerar(raiz, tempo) });
    }
    l.seq = i + 1;
    l.hash_anterior = i === 0 ? "0".repeat(64) : linhas[i - 1].hash;
    const { hash: _, ...semHash } = l;
    l.hash = sha(canonico(semHash));
  });
  return linhas;
}

export const evDe = (tabela, valor = (l) => l.valor_centavos) => {
  const pesos = tabela.linhas.reduce((s, l) => s + BigInt(l.peso), 0n);
  const soma = tabela.linhas.reduce((s, l) => s + BigInt(l.peso) * BigInt(valor(l)), 0n);
  return Number((soma * 10000n) / (pesos * BigInt(tabela.preco_centavos)));
};

// --- o registro --------------------------------------------------------------------

export class Gerador {
  constructor(inicio = "2026-12-20T12:00:00Z") {
    this.chaves = null; // com a linha `protocolo`, as compras passam a ter pedido
    this.comSegredo = false; // com a versão 3, os pedidos levam o compromisso de um segredo
    this.segredos = new Map(); // id do pedido -> segredo do jogador (Buffer)
    this.cancelamentos = new Map(); // id do pedido -> chave de cancelamento (Buffer)
    this.porHash = new Map(); // server_seed_hash -> par, para os que ficaram retidos
    this.linhas = [];
    this.relogio = Date.parse(inicio);
    this.pares = new Map();
    this.tabela = null;
  }

  linha(tipo, dados, segundos = 1) {
    this.relogio += segundos * 1000;
    const l = { seq: this.linhas.length + 1, tipo, criado_em: iso(this.relogio), dados, hash_anterior: "", hash: "" };
    this.linhas.push(l);
    encadear(this.linhas, this.linhas.length - 1);
    return l;
  }

  irPara(quando) { this.relogio = Date.parse(quando) - 1000; }

  precos(data) {
    const cotacao = (venda) => ({ venda, data });
    this.linha("precos_do_dia", { data, cartas: 4, ok: 4, em_revisao: 0, sem_preco: 0,
      ptax: { EUR: cotacao("6.1234"), USD: cotacao("5.4321") }, precos_hash: sha(data) });
  }

  /** Publica; sem `valeDesde`, é a inaugural. Quem chama troca `this.tabela` na hora de valer. */
  publicar(tabela, precosDe, valeDesde, recompra_bps) {
    const hash = sha(canonico(tabela));
    this.linha("publicacao_tabela", { pacote_id: tabela.pacote_id, versao: tabela.versao, tabela_hash: hash,
      vale_desde: valeDesde ?? iso(this.relogio + 1000), precos_de: precosDe, tabela,
      ...(recompra_bps === undefined ? {} : { recompra_bps }), ...(valeDesde ? {} : { inaugural: true }) });
    return { tabela, hash };
  }

  credito(jogador, valor_centavos = 20000) { this.linha("credito_teste", { jogador, valor_centavos }); }

  novoPar(jogador, clientSeed) {
    const par = (this.pares.get(jogador)?.par ?? 0) + 1;
    const semente = createHash("sha256").update(`semente de teste ${jogador} ${par}`).digest();
    const p = { jogador, par, semente, server_seed_hash: sha(semente), client_seed: clientSeed ?? `cliente ${jogador} ${par}`, nonce: 0, aberturas: 0 };
    this.pares.set(jogador, p);
    this.porHash.set(p.server_seed_hash, p);
    this.linha("compromisso_semente", { jogador, par, server_seed_hash: p.server_seed_hash });
    this.linha("ativacao_semente", { jogador, par, server_seed_hash: p.server_seed_hash, client_seed: p.client_seed });
    return p;
  }

  /** Compra e sorteio: uma linha no protocolo antigo, pedido e abertura no 2. */
  abrir(jogador, forcarCarta) {
    if (this.chaves) return this.sortear(this.pedir(jogador, forcarCarta), forcarCarta);
    const { tabela, hash } = this.tabela;
    const p = this.pares.get(jogador);
    const nonce = p.nonce++;
    return this.registrarAbertura({ ...this.uso(jogador, nonce), preco_centavos: tabela.preco_centavos }, tabela, hash, forcarCarta);
  }

  uso(jogador, nonce) {
    const p = this.pares.get(jogador);
    const { tabela, hash } = this.tabela;
    return { jogador, par: p.par, server_seed_hash: p.server_seed_hash, client_seed: p.client_seed, nonce,
      pacote_id: tabela.pacote_id, versao: tabela.versao, tabela_hash: hash };
  }

  registrarAbertura(repetidos, tabela, hash, forcarCarta, citacao = {}) {
    const p = this.porHash.get(repetidos.server_seed_hash);
    p.aberturas++;
    const sorteada = sortearDeOutroJeito(p.semente, tabela, hash, repetidos.client_seed, repetidos.nonce, this.segredos.get(citacao.pedido));
    const mostrada = forcarCarta ? tabela.linhas.find((l) => l.card_id === forcarCarta) : sorteada;
    return this.linha("abertura", {
      abertura: `ab_${this.linhas.length + 1}`, ...citacao, ...repetidos, carta: mostrada.card_id, valor_centavos: mostrada.valor_centavos,
      ...(forcarCarta ? { forcada: true, carta_sorteada: sorteada.card_id } : {}),
    });
  }

  recomprar(abertura, precos_de, percentual_bps = 8500) {
    const { jogador, abertura: id, carta, valor_centavos } = abertura.dados;
    return this.linha("recompra", { jogador, abertura: id, abertura_seq: abertura.seq, carta, valor_centavos, precos_de, percentual_bps,
      pago_centavos: Math.floor((valor_centavos * percentual_bps) / 10000), ...(this.chaves ? { arredondamento: "para_baixo" } : {}) });
  }

  /** O par é o atual do jogador, a não ser que venha outro (um retido). */
  revelar(jogador, motivo, qual = this.pares.get(jogador)) {
    const { par, semente, server_seed_hash, client_seed, aberturas } = qual;
    return this.linha("revelacao_semente", { jogador, par, server_seed: semente.toString("hex"), server_seed_hash, client_seed, aberturas,
      ...(motivo ? { motivo } : {}) });
  }

  trocarPar(jogador) {
    this.revelar(jogador);
    this.novoPar(jogador);
  }

  // --- protocolo 2 ---

  protocolo(nome = "casa") {
    this.chaves = parDeChaves(nome);
    return this.linha("protocolo", { ...PROTOCOLO, chave_publica: this.chaves.publica });
  }

  /** Versão 3 das regras: dos pedidos seguintes em diante, sorteio v2. */
  protocolo3(nome = "casa") {
    this.chaves = parDeChaves(nome);
    this.comSegredo = true;
    return this.linha("protocolo", { ...PROTOCOLO_3, chave_publica: this.chaves.publica });
  }

  /** O segredo do pedido, em hex, como o aparelho do jogador guardaria. */
  segredo(pedido) { return this.segredos.get(pedido.dados.pedido).toString("hex"); }

  chaveDeCancelar(pedido) { return this.cancelamentos.get(pedido.dados.pedido).toString("hex"); }

  /** O texto que o aparelho exporta, para as compras dadas. */
  textoDeResgate(...pedidos) {
    return { formato: "pacotes-de-cartas/resgate/1", casa: "https://jogo.exemplo",
      compras: pedidos.map((p) => ({ recibo: this.recibo(p), segredo_pedido: this.segredo(p), primeiro_envio_em: null })),
      tabelas: Object.fromEntries(pedidos.map((p) => [p.dados.tabela_hash, structuredClone(this.linhas.find((l) => l.dados.tabela && l.dados.tabela_hash === p.dados.tabela_hash).dados.tabela)])) };
  }

  /** O texto que o aparelho exporta para compras que o jogador mandou cancelar: sem segredo, sem tabela. */
  textoDeCancelamento(...pedidos) {
    return { formato: "pacotes-de-cartas/resgate/1", casa: "https://jogo.exemplo", tabelas: {},
      compras: pedidos.map((p) => ({ recibo: this.recibo(p), segredo_cancelamento: this.chaveDeCancelar(p), primeiro_envio_em: null })) };
  }

  recibo(linha) { return assinarRecibo(linha, this.chaves); }

  pedir(jogador, forcar) {
    const p = this.pares.get(jogador);
    const id = `pe_${this.linhas.length + 1}`;
    const segredo = this.comSegredo ? digerir(`segredo de teste ${id} ${jogador}`) : null;
    const cancelar = digerir(`cancelamento de teste ${id} ${jogador}`);
    if (segredo) this.segredos.set(id, segredo);
    if (segredo) this.cancelamentos.set(id, cancelar);
    return this.linha("pedido", { pedido: id, ...(segredo ? { protocolo: "v2", compromisso_pedido: sha(segredo), compromisso_cancelamento: sha(cancelar) } : {}), ...this.uso(jogador, p.nonce++), preco_centavos: this.tabela.tabela.preco_centavos,
      chave_idempotencia: `chave ${this.linhas.length + 1}`, ...(forcar ? { forcar } : {}) });
  }

  sortear(pedido, forcarCarta) {
    const { pedido: id, chave_idempotencia: _, forcar: __, protocolo, compromisso_pedido: ___, compromisso_cancelamento: ____, ...repetidos } = pedido.dados;
    const { tabela, hash } = this.tabela;
    return this.registrarAbertura(repetidos, tabela, hash, forcarCarta, { pedido: id, pedido_seq: pedido.seq,
      ...(protocolo ? { protocolo, segredo_pedido: this.segredo(pedido) } : this.comSegredo ? { protocolo: "v1" } : {}) });
  }

  /** O segredo chegou, mas a carta não pôde sair na hora; com `resgate`, veio pela página de resgate ({ primeiro_envio_em }). */
  entregarSegredo(pedido, resgate) {
    const { pedido: id, jogador } = pedido.dados;
    return this.linha("revelacao_pedido", { pedido: id, pedido_seq: pedido.seq, jogador, segredo_pedido: this.segredo(pedido),
      ...(resgate ? { via: "resgate", ...resgate } : {}) });
  }

  /** A mesma chave de idempotência, com outro compromisso. */
  recusar(pedido) {
    const { pedido: id, jogador, chave_idempotencia } = pedido.dados;
    return this.linha("pedido_recusado", { jogador, chave_idempotencia, pedido: id, pedido_seq: pedido.seq,
      compromisso_pedido: sha(`outro compromisso ${id}`), motivo: "chave_reusada" });
  }

  estornar(pedido, motivo = "semente_ilegivel") {
    const { pedido: id, jogador, preco_centavos } = pedido.dados;
    return this.linha("estorno", { pedido: id, pedido_seq: pedido.seq, jogador, valor_centavos: preco_centavos, motivo });
  }

  /** O jogador cancela: a chave que só o aparelho tem vai junto. */
  cancelar(pedido) {
    const { pedido: id, jogador, preco_centavos } = pedido.dados;
    return this.linha("estorno", { pedido: id, pedido_seq: pedido.seq, jogador, valor_centavos: preco_centavos, motivo: "cancelado_pelo_jogador",
      segredo_cancelamento: this.chaveDeCancelar(pedido) });
  }

  /** A casa diz que perdeu a semente do par. */
  perder(jogador, qual = this.pares.get(jogador)) {
    const { par, server_seed_hash, client_seed, aberturas } = qual;
    return this.linha("par_perdido", { jogador, par, server_seed_hash, client_seed, aberturas, motivo: "semente_ilegivel" });
  }

  /** `mudanca` são preços novos por carta; a decisão sai da conta, a não ser que `por` diga outra coisa. */
  conferir({ tabela, hash }, mudanca = {}, por = {}) {
    const preco = (l) => mudanca[l.card_id] ?? l.valor_centavos;
    const [alvo, ev] = [evDe(tabela), evDe(tabela, preco)];
    const dentro = Math.abs(ev - alvo) <= 500;
    const cotacao = { venda: "5.4321", data: iso(this.relogio).slice(0, 10) };
    return this.linha("conferencia_tabela", { pacote_id: tabela.pacote_id, versao: tabela.versao, tabela_hash: hash,
      resultado: dentro ? "entra" : "freada", motivo: dentro ? "dentro_do_limite" : "ev_fora_do_limite", ev_alvo_bps: alvo, ev_bps: ev,
      precos: Object.fromEntries(tabela.linhas.map((l) => [l.card_id, preco(l)])), sem_leitura: [], ptax: { EUR: cotacao, USD: cotacao }, ...por });
  }

  /** Carimba a última linha. */
  ancorar(dia) {
    const { seq, hash } = this.linhas.at(-1);
    return this.linha("ancora_diaria", { dia, ate_seq: seq, ate_hash: hash, prova: provar(hash).prova });
  }

  confirmar(ancora, blocoEm, altura = 929000, opcoes) {
    const { prova, raiz } = provar(ancora.dados.ate_hash, altura);
    return this.linha("ancora_confirmada", { dia: ancora.dados.dia, ancora_seq: ancora.seq, altura, cabecalho: minerar(raiz, Date.parse(blocoEm), opcoes), prova });
  }
}

const iso = (ms) => new Date(ms).toISOString().replace(".000Z", "Z");

/** Dois jogadores, duas versões de tabela, dois pares revelados, dois esperando, uma forçada, recompra e ajuste. */
export function registroPequeno() {
  const g = new Gerador();
  g.precos("2026-12-20");
  g.tabela = g.publicar(TABELA_DEMO, "2026-12-20");
  g.credito("j_a");
  g.credito("j_b");
  g.novoPar("j_a", "João & <b>ç</b> 你好");
  g.novoPar("j_b");
  const primeira = g.abrir("j_a");
  g.abrir("j_b");
  g.abrir("j_a");
  g.recomprar(primeira, "2026-12-20");
  g.irPara("2026-12-21T09:00:00Z");
  g.precos("2026-12-21");
  const nova = structuredClone(TABELA_DEMO);
  nova.versao = 2;
  nova.linhas[0].valor_centavos = 110;
  const v2 = g.publicar(nova, "2026-12-21", "2026-12-21T15:00:00Z");
  g.abrir("j_a"); // ainda na versão 1
  g.irPara("2026-12-21T15:00:00Z");
  g.tabela = v2;
  g.revelar("j_a"); // regra 10: tabela nova pede par novo
  g.novoPar("j_a");
  g.abrir("j_a");
  g.abrir("j_a", "sv03.5-199");
  g.revelar("j_a");
  g.novoPar("j_a");
  g.abrir("j_a");
  g.linha("ajuste", { jogador: "j_b", valor_centavos: -500, motivo: "correção de teste" });
  return g.linhas;
}

/**
 * O caso real de produção: começa no protocolo antigo, com pares em uso, e passa ao 2 no meio.
 * Tem um pouco de tudo: par antigo que continua, demonstração, tabela que entra, tabela freada,
 * âncora confirmada e pendente, e um pedido ainda em aberto no fim. Devolve o gerador, para continuar dali.
 */
export function registroNovo() {
  const g = new Gerador();
  g.precos("2026-12-20");
  g.tabela = g.publicar(TABELA_DEMO, "2026-12-20");
  for (const j of ["j_a", "j_b", "j_c"]) g.credito(j);
  for (const j of ["j_a", "j_b", "j_c"]) g.novoPar(j);
  g.abrir("j_a");
  g.recomprar(g.abrir("j_a"), "2026-12-20");
  g.abrir("j_b");

  g.irPara("2026-12-20T18:00:00Z");
  g.protocolo();
  g.linha("verificador_publicado", { arquivo: "verificador.html", sha256: sha("verificador"), bytes: 123456 });
  g.recomprar(g.abrir("j_a"), "2026-12-20"); // o par antigo continua: nonce 2
  g.abrir("j_b", "sv03.5-199");
  g.abrir("j_c");
  g.irPara("2026-12-21T02:55:00Z");
  const ancora = g.ancorar("2026-12-20");

  g.irPara("2026-12-21T09:00:00Z");
  g.precos("2026-12-21");
  const mudar = (versao, valor) => {
    const t = structuredClone(TABELA_DEMO);
    t.versao = versao;
    t.linhas[0].valor_centavos = valor;
    return t;
  };
  const v2 = g.publicar(mudar(2, 110), "2026-12-21", "2026-12-21T15:00:00Z", 8500);
  g.irPara("2026-12-21T14:30:00Z");
  g.conferir(v2, { "sv03.5-003": 1600 });
  g.irPara("2026-12-21T15:00:00Z");
  g.tabela = v2;
  g.trocarPar("j_a");
  g.abrir("j_a");
  g.abrir("j_a");
  g.trocarPar("j_b");
  g.abrir("j_b");
  g.irPara("2026-12-21T20:00:00Z");
  g.confirmar(ancora, "2026-12-21T05:00:00Z");
  g.irPara("2026-12-22T02:55:00Z");
  g.ancorar("2026-12-21");

  g.irPara("2026-12-22T09:00:00Z");
  g.precos("2026-12-22");
  const v3 = g.publicar(mudar(3, 120), "2026-12-22", "2026-12-22T15:00:00Z", 9000);
  g.irPara("2026-12-22T14:30:00Z");
  g.conferir(v3, { "sv03.5-199": 100000 }); // a carta mais cara despencou: freada, e a versão 2 continua
  g.irPara("2026-12-22T15:00:00Z");
  g.trocarPar("j_a");
  g.abrir("j_a");
  g.trocarPar("j_b");
  g.pedir("j_b");
  return g;
}

/**
 * O registro novo, que passa à versão 3 com um pedido v1 ainda em aberto. Depois: compras v2 no mesmo par, segredo
 * entregue antes da carta, chave reusada, demonstração, um par retido por um pedido esquecido, que sai pelo resgate um dia
 * depois, um cancelamento e um pedido v2 em aberto no fim.
 */
export function registroMisto() {
  const g = registroNovo();
  const pedidoAntigo = g.linhas.at(-1);
  g.protocolo3();
  g.sortear(pedidoAntigo); // v1, porque o pedido é v1
  g.abrir("j_a");
  g.recomprar(g.abrir("j_a"), "2026-12-22", 8500);
  const lento = g.pedir("j_a");
  g.recusar(lento);
  g.relogio += 5 * 3600 * 1000;
  g.entregarSegredo(lento);
  g.sortear(lento);
  g.abrir("j_a", "sv03.5-199");
  const esquecido = g.pedir("j_b");
  g.irPara("2026-12-23T02:55:00Z");
  g.ancorar("2026-12-22");
  const retido = g.pares.get("j_b");
  g.novoPar("j_b"); // o esquecido prende o par dele, e o jogador segue com outro
  g.abrir("j_b");
  g.relogio = Date.parse(esquecido.criado_em) + 24 * 3600 * 1000 - 1000;
  g.entregarSegredo(esquecido, { primeiro_envio_em: iso(Date.parse(esquecido.criado_em) + 5000) });
  g.sortear(esquecido);
  g.revelar("j_b", undefined, retido);
  g.cancelar(g.pedir("j_a"));
  g.abrir("j_a"); // o par continua, e o nonce do cancelado ficou gasto
  g.revelar("j_a");
  g.trocarPar("j_b");
  g.pedir("j_b");
  return g;
}

/** Lote do aceite: 10.000 aberturas, 50 jogadores, 3 trocas de semente por jogador (e a última revelada). */
export function registroGrande({ jogadores = 50, pares = 4, aberturasPorPar = 50, cartas = 300, protocolo2 = false, misto = false } = {}) {
  const g = new Gerador();
  g.precos("2026-12-20");
  const linhas = Array.from({ length: cartas }, (_, i) => ({
    card_id: `sv03.5-${String(i + 1).padStart(3, "0")}`, peso: Math.ceil(1e12 / (i + 1) ** 2), valor_centavos: 50 + i * 90 }));
  g.tabela = g.publicar({ pacote_id: "pacote-demo", versao: 1, preco_centavos: 990, teto_centavos: 30000, linhas }, "2026-12-20");
  if (protocolo2 || misto) g.protocolo();
  const ids = Array.from({ length: jogadores }, (_, i) => `j_${i}`);
  for (const id of ids) g.credito(id, 1e6);
  for (let p = 0; p < pares; p++) {
    if (misto && p === pares / 2) g.protocolo3();
    for (const id of ids) g.novoPar(id);
    for (let n = 0; n < aberturasPorPar; n++) for (const id of ids) g.recomprar(g.abrir(id), "2026-12-20");
    for (const id of ids) g.revelar(id);
    if (protocolo2 || misto) g.ancorar(`2026-12-${20 + p}`);
  }
  return g.linhas;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const pedido = process.argv[2];
  const registros = {
    pequeno: registroPequeno, novo: () => registroNovo().linhas, misto: () => registroMisto().linhas, grande: registroGrande, grande2: () => registroGrande({ protocolo2: true }),
    grande3: () => registroGrande({ misto: true }),
  };
  if (Object.hasOwn(registros, pedido ?? "")) process.stdout.write(JSON.stringify(registros[pedido]()));
  else if (pedido === "medir") {
    for (const opcoes of [{}, { protocolo2: true }, { misto: true }]) {
      const linhas = registroGrande(opcoes);
      for (let i = 0; i < 3; i++) {
        const inicio = performance.now();
        const r = await verificarRegistro(linhas);
        const segundos = ((performance.now() - inicio) / 1000).toFixed(2);
        console.log(`${segundos} s: ok=${r.ok}, ${r.linhas} linhas, ${r.contagens.recalculadas} de ${r.contagens.aberturas} aberturas recalculadas, ${r.contagens.jogadores} jogadores`);
      }
    }
  } else {
    console.error("uso: node sintetico.mjs medir|pequeno|novo|misto|grande|grande2|grande3");
    process.exitCode = 2;
  }
}
