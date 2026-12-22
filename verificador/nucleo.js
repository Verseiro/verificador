// Núcleo do verificador independente do registro público de sorteios.
// Escrito só a partir da especificação (itens 3, 4 e 13) e do formato público do registro.
// Roda igual no navegador e no Node 22: sem imports, sem DOM, sem rede.
//
// O campo `regra` dos erros é sempre texto:
//   "1" a "17"   regras numeradas do formato público
//   "protocolo"  linha `protocolo` com valores que não são os combinados
//   "formato"    linha ou campo fora do formato
//   "hash"       o hash da linha não é o do conteúdo dela (especificação, item 4)
//   "tempo"      criado_em anda para trás
//   "revelacao"  a semente revelada não é a do compromisso (especificação, item 3.1)
//   "sorteio"    a conta refeita dá outra carta (especificação, itens 3.2 e 3.3)
//   "ancora"     o registro não bate com uma âncora guardada fora dele
//   "recibo"     o registro não bate com um recibo assinado que o jogador guardou

export const LIMITE_DE_ERROS = 200;
export const MAX_ABERTURAS_POR_PAR = 1000;
export const HASH_ZERO = "0".repeat(64);

const DOIS_48 = 2 ** 48;
const DOIS_32 = 2 ** 32;
const BLOCOS_POR_HMAC = 5;
const MAX_CONTADOR = 10000; // só evita laço infinito com fonte de blocos defeituosa
const ANTECEDENCIA_TABELA_MS = 5.5 * 3600 * 1000;
const TAMANHO_DO_LOTE = 500;

const MINUTO = 60 * 1000;
const HORA = 60 * MINUTO;
const DIA = 24 * HORA;

// Protocolo 2: a linha `protocolo` tem de trazer exatamente estes valores; só a chave varia.
const VALORES_DO_PROTOCOLO = {
  versao: 2,
  prazo_desfecho_s: 900,
  prazo_revelacao_dias: 7,
  freio_bps: 500,
  ancora: "opentimestamps",
  ancora_max_h: 30,
  recompra: "valor_centavos x percentual_bps / 10000, arredondado para baixo ao centavo",
};
// Versão 3 das regras: o sorteio passa a depender de um segredo do aparelho do jogador (fórmula "v2"), e o pedido
// só termina com a carta ou com um cancelamento que só o jogador consegue fazer.
const VALORES_DA_VERSAO_3 = { ...VALORES_DO_PROTOCOLO, versao: 3, sorteio: "v2", resultado: "vinculante" };
const PRAZO_DESFECHO_MS = VALORES_DO_PROTOCOLO.prazo_desfecho_s * 1000;
const PRAZO_REVELACAO_MS = (VALORES_DO_PROTOCOLO.prazo_revelacao_dias + 1) * DIA; // com o dia de tolerância
const MAX_SEM_ANCORA_MS = VALORES_DO_PROTOCOLO.ancora_max_h * HORA;
const PRAZO_CONFIRMACAO_MS = 7 * DIA;
const BLOCO_ANTES_MS = 2 * HORA;
const BLOCO_DEPOIS_MS = 7 * DIA;
const JANELA_CONFERENCIA_MS = 60 * MINUTO;
const TRABALHO_MINIMO_BITS = 76; // hash do bloco menor que 2^(256 - 76) = 2^180

const HEX_64 = /^[0-9a-f]{64}$/;
const HEX_64_QUALQUER_CAIXA = /^[0-9a-fA-F]{64}$/;
const HEX_128_QUALQUER_CAIXA = /^[0-9a-fA-F]{128}$/;
const HEX_160 = /^[0-9a-f]{160}$/;
const DATA_HORA = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
const SUBSTITUTO_SOLTO = /\p{Surrogate}/u;
const DATA = /^\d{4}-\d{2}-\d{2}$/;

const codificador = new TextEncoder();

// ---------------------------------------------------------------------------
// Bytes, hashes e JSON canônico
// ---------------------------------------------------------------------------

function cripto() {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error("crypto.subtle não está disponível: abra a página por HTTPS (ou localhost), ou use Node 22.");
  }
  return subtle;
}

const HEX_DO_BYTE = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));

export function paraHex(bytes) {
  let texto = "";
  for (const b of bytes) texto += HEX_DO_BYTE[b];
  return texto;
}

export function deHex(texto) {
  if (typeof texto !== "string" || texto.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(texto)) {
    throw new Error("texto hexadecimal inválido");
  }
  const bytes = new Uint8Array(texto.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(texto.slice(2 * i, 2 * i + 2), 16);
  return bytes;
}

/** SHA-256 em hex minúsculo; texto entra como UTF-8. */
export async function sha256Hex(entrada) {
  const bytes = typeof entrada === "string" ? codificador.encode(entrada) : entrada;
  return paraHex(new Uint8Array(await cripto().digest("SHA-256", bytes)));
}

export function importarChaveHmac(bytesDaSemente) {
  return cripto().importKey("raw", bytesDaSemente, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
}

export async function hmacSha256(chave, mensagem) {
  return new Uint8Array(await cripto().sign("HMAC", chave, codificador.encode(mensagem)));
}

/**
 * JSON canônico (RFC 8785). Números e textos seguem o ECMAScript, como o RFC manda;
 * as chaves vão em ordem de unidades UTF-16, que é a ordem do sort() padrão.
 */
export function canonico(valor) {
  if (valor === null || typeof valor === "boolean") return String(valor);
  if (typeof valor === "number") {
    if (!Number.isFinite(valor)) throw new Error("número não finito não existe em JSON");
    return JSON.stringify(valor);
  }
  if (typeof valor === "string") {
    if (SUBSTITUTO_SOLTO.test(valor)) throw new Error("texto com substituto UTF-16 solto");
    return JSON.stringify(valor);
  }
  if (Array.isArray(valor)) return `[${Array.from(valor, canonico).join(",")}]`;
  if (typeof valor === "object") {
    const partes = Object.keys(valor).sort().map((chave) => `${canonico(chave)}:${canonico(valor[chave])}`);
    return `{${partes.join(",")}}`;
  }
  throw new Error(`tipo sem representação em JSON: ${typeof valor}`);
}

/** Hash de uma linha do registro: cobre tudo, menos o próprio campo `hash`. */
export async function hashLinha({ seq, tipo, criado_em, dados, hash_anterior }) {
  return sha256Hex(canonico({ seq, tipo, criado_em, dados, hash_anterior }));
}

export async function hashTabela(tabela) {
  return sha256Hex(canonico(tabela));
}

// ---------------------------------------------------------------------------
// Sorteio
// ---------------------------------------------------------------------------

/** Fórmula v1, ou v2 quando `protocolo` é "v2": aí entra também o segredo do pedido, em hex minúsculo. */
export function montarMensagem({ client_seed, nonce, pacote_id, tabela_hash, protocolo, segredo_pedido }) {
  const v1 = `${client_seed}:${nonce}:${pacote_id}:${tabela_hash}`;
  return protocolo === "v2" ? `v2:${v1}:${segredo_pedido}` : v1;
}

/** Bloco b (0 a 4) do HMAC: 6 bytes big-endian. Cabe exato num Number (menor que 2^53). */
export function lerBloco(bytes, b) {
  const visao = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  return visao.getUint16(6 * b) * DOIS_32 + visao.getUint32(6 * b + 2);
}

export function limiteSemVies(total) {
  if (!Number.isSafeInteger(total) || total < 1 || total > DOIS_48) {
    throw new Error("a soma dos pesos precisa estar entre 1 e 2^48");
  }
  return DOIS_48 - (DOIS_48 % total);
}

/**
 * Índice sem viés. `fonte(contador)` devolve os 32 bytes do HMAC daquele contador
 * (0 = mensagem pura; k > 0 = mensagem + ":k"). Fica separada para poder ser testada.
 */
export async function escolherIndice(fonte, total) {
  const limite = limiteSemVies(total);
  for (let contador = 0; contador <= MAX_CONTADOR; contador++) {
    const bytes = await fonte(contador);
    for (let bloco = 0; bloco < BLOCOS_POR_HMAC; bloco++) {
      const r = lerBloco(bytes, bloco);
      if (r < limite) return { r, indice: r % total, bloco, contador, bytes, limite };
    }
  }
  throw new Error("nenhum bloco aceito");
}

function compararBytes(a, b) {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i] - b[i];
  return a.length - b.length;
}

/**
 * Pré-processa uma tabela: ordem por bytes UTF-8, pesos acumulados e valor por carta.
 * Devolve também os problemas de conteúdo; `sorteavel` diz se dá para sortear com ela.
 */
export function prepararTabela(tabela) {
  const problemas = [];
  const pronta = { problemas, sorteavel: false, cartas: [], acumulado: [], total: 0, valorPorCarta: new Map(), preco: undefined };
  if (!ehObjeto(tabela)) {
    problemas.push("a tabela não é um objeto");
    return pronta;
  }
  camposSobrando(tabela, ["pacote_id", "versao", "preco_centavos", "teto_centavos", "linhas"], "tabela.", problemas);
  if (!textoCheio(tabela.pacote_id)) problemas.push("tabela.pacote_id inválido");
  if (!inteiroPositivo(tabela.versao)) problemas.push("tabela.versao inválida");
  if (inteiroNaoNegativo(tabela.preco_centavos)) pronta.preco = tabela.preco_centavos;
  else problemas.push("tabela.preco_centavos inválido");
  const temTeto = inteiroNaoNegativo(tabela.teto_centavos);
  if (!temTeto) problemas.push("tabela.teto_centavos inválido");
  if (!Array.isArray(tabela.linhas) || tabela.linhas.length === 0) {
    problemas.push("a tabela não tem cartas");
    return pronta;
  }
  let utilizavel = true;
  const cartas = [];
  for (const [i, linha] of tabela.linhas.entries()) {
    if (!ehObjeto(linha) || !textoCheio(linha.card_id) || !inteiroNaoNegativo(linha.peso)) {
      problemas.push(`carta ${i + 1} da tabela sem card_id ou peso inteiro`);
      utilizavel = false;
      continue;
    }
    camposSobrando(linha, ["card_id", "peso", "valor_centavos"], `${linha.card_id}.`, problemas);
    if (linha.peso === 0) problemas.push(`a carta ${linha.card_id} tem chance zero`);
    if (pronta.valorPorCarta.has(linha.card_id)) {
      problemas.push(`a carta ${linha.card_id} aparece duas vezes`);
      utilizavel = false;
    }
    if (!inteiroNaoNegativo(linha.valor_centavos)) problemas.push(`a carta ${linha.card_id} não tem valor inteiro`);
    else if (temTeto && linha.valor_centavos > tabela.teto_centavos) problemas.push(`a carta ${linha.card_id} passa do teto`);
    pronta.valorPorCarta.set(linha.card_id, linha.valor_centavos);
    cartas.push({ card_id: linha.card_id, peso: linha.peso, bytes: codificador.encode(linha.card_id) });
  }
  cartas.sort((a, b) => compararBytes(a.bytes, b.bytes));
  let total = 0;
  for (const { card_id, peso } of cartas) {
    total += peso;
    if (total > DOIS_48) break;
    pronta.cartas.push(card_id);
    pronta.acumulado.push(total);
  }
  pronta.total = total;
  if (total < 1 || total > DOIS_48) {
    problemas.push("a soma dos pesos não está entre 1 e 2^48");
    utilizavel = false;
  }
  pronta.sorteavel = utilizavel;
  return pronta;
}

/** Primeira carta cujo peso acumulado passa do índice (busca binária). */
export function cartaDoIndice(pronta, indice) {
  let inicio = 0;
  let fim = pronta.acumulado.length - 1;
  while (inicio < fim) {
    const meio = (inicio + fim) >>> 1;
    if (pronta.acumulado[meio] > indice) fim = meio;
    else inicio = meio + 1;
  }
  return pronta.cartas[inicio];
}

/** Refaz um sorteio inteiro. `pronta` vem de prepararTabela; `chave`, de importarChaveHmac. */
export async function sortear(chave, pronta, dados) {
  const base = montarMensagem(dados);
  const mensagemDo = (contador) => (contador === 0 ? base : `${base}:${contador}`);
  const s = await escolherIndice((contador) => hmacSha256(chave, mensagemDo(contador)), pronta.total);
  return {
    mensagem: mensagemDo(s.contador),
    hmac: paraHex(s.bytes),
    contador: s.contador,
    bloco: s.bloco,
    r: s.r,
    indice: s.indice,
    total: pronta.total,
    limite: s.limite,
    carta: cartaDoIndice(pronta, s.indice),
  };
}

// ---------------------------------------------------------------------------
// Formato dos eventos
// ---------------------------------------------------------------------------

function ehObjeto(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}
const texto = (v) => typeof v === "string";
const textoCheio = (v) => typeof v === "string" && v.length > 0;
const hash64 = (v) => typeof v === "string" && HEX_64.test(v);
const semente = (v) => typeof v === "string" && HEX_64_QUALQUER_CAIXA.test(v);
const inteiro = (v) => Number.isSafeInteger(v);
const inteiroPositivo = (v) => Number.isSafeInteger(v) && v > 0;
const inteiroNaoNegativo = (v) => Number.isSafeInteger(v) && v >= 0;
const dia = (v) => typeof v === "string" && DATA.test(v) && instante(`${v}T00:00:00Z`) !== null;
const dataHora = (v) => instante(v) !== null;
const cotacao = (v) => ehObjeto(v) && textoCheio(v.venda) && textoCheio(v.data);
const ptax = (v) => ehObjeto(v) && cotacao(v.EUR) && cotacao(v.USD);

/** Milissegundos de um `AAAA-MM-DDTHH:MM:SSZ` que existe no calendário, ou null. */
function instante(v) {
  if (typeof v !== "string" || !DATA_HORA.test(v)) return null;
  const ms = Date.parse(v);
  if (Number.isNaN(ms) || new Date(ms).toISOString().slice(0, 19) !== v.slice(0, 19)) return null;
  return ms;
}

const CAMPOS_DA_LINHA = ["seq", "tipo", "criado_em", "dados", "hash_anterior", "hash"];

const CAMPOS = {
  precos_do_dia: {
    data: dia, cartas: inteiroNaoNegativo, ok: inteiroNaoNegativo, em_revisao: inteiroNaoNegativo,
    sem_preco: inteiroNaoNegativo, ptax, precos_hash: hash64,
  },
  publicacao_tabela: {
    pacote_id: textoCheio, versao: inteiroPositivo, tabela_hash: hash64, vale_desde: dataHora,
    precos_de: textoCheio, tabela: ehObjeto,
  },
  compromisso_semente: { jogador: textoCheio, par: inteiroPositivo, server_seed_hash: hash64 },
  ativacao_semente: { jogador: textoCheio, par: inteiroPositivo, server_seed_hash: hash64, client_seed: texto },
  abertura: {
    abertura: textoCheio, jogador: textoCheio, par: inteiroPositivo, server_seed_hash: hash64, client_seed: texto,
    nonce: inteiroNaoNegativo, pacote_id: textoCheio, versao: inteiroPositivo, tabela_hash: hash64,
    carta: textoCheio, valor_centavos: inteiroNaoNegativo, preco_centavos: inteiroNaoNegativo,
  },
  revelacao_semente: {
    jogador: textoCheio, par: inteiroPositivo, server_seed: semente, server_seed_hash: hash64,
    client_seed: texto, aberturas: inteiroNaoNegativo,
  },
  recompra: {
    jogador: textoCheio, abertura: textoCheio, abertura_seq: inteiroPositivo, carta: textoCheio,
    valor_centavos: inteiroNaoNegativo, precos_de: textoCheio, percentual_bps: inteiroNaoNegativo,
    pago_centavos: inteiroNaoNegativo,
  },
  credito_teste: { jogador: textoCheio, valor_centavos: inteiroPositivo },
  ajuste: { jogador: textoCheio, valor_centavos: inteiro, motivo: textoCheio },
};

const CAMPOS_OPCIONAIS = {
  publicacao_tabela: { inaugural: (v) => v === true },
  abertura: { forcada: (v) => v === true, carta_sorteada: textoCheio },
};

const percentualBps = (v) => inteiroNaoNegativo(v) && v <= 10000;
const umDe = (...opcoes) => (v) => opcoes.includes(v);
const qualquer = () => true; // conferido depois, pela regra própria

/** A linha `protocolo` e tudo o que vem depois dela. */
const CAMPOS_V2 = {
  ...CAMPOS,
  protocolo: { chave_publica: hash64 },
  verificador_publicado: { arquivo: textoCheio, sha256: hash64, bytes: inteiroPositivo },
  pedido: {
    pedido: textoCheio, jogador: textoCheio, par: inteiroPositivo, server_seed_hash: hash64, client_seed: texto,
    nonce: inteiroNaoNegativo, pacote_id: textoCheio, versao: inteiroPositivo, tabela_hash: hash64,
    preco_centavos: inteiroNaoNegativo, chave_idempotencia: textoCheio,
  },
  estorno: {
    pedido: textoCheio, pedido_seq: inteiroPositivo, jogador: textoCheio, valor_centavos: inteiroNaoNegativo,
    motivo: umDe("semente_ilegivel"),
  },
  par_perdido: {
    jogador: textoCheio, par: inteiroPositivo, server_seed_hash: hash64, client_seed: texto, aberturas: inteiroNaoNegativo,
    motivo: umDe("semente_ilegivel"),
  },
  conferencia_tabela: {
    pacote_id: textoCheio, versao: inteiroPositivo, tabela_hash: hash64, resultado: umDe("entra", "freada"),
    motivo: umDe("dentro_do_limite", "ev_fora_do_limite", "sem_leitura"), ev_alvo_bps: inteiroNaoNegativo,
    ev_bps: (v) => v === null || inteiroNaoNegativo(v), precos: ehObjeto,
    sem_leitura: (v) => Array.isArray(v) && v.every(textoCheio), ptax: (v) => v === null || ptax(v),
  },
  ancora_diaria: { dia, ate_seq: inteiroPositivo, ate_hash: hash64, prova: textoCheio },
  ancora_confirmada: {
    dia, ancora_seq: inteiroPositivo, altura: inteiroPositivo, cabecalho: (v) => texto(v) && HEX_160.test(v), prova: textoCheio,
  },
};

const CAMPOS_OPCIONAIS_V2 = {
  ...CAMPOS_OPCIONAIS,
  publicacao_tabela: { ...CAMPOS_OPCIONAIS.publicacao_tabela, recompra_bps: percentualBps },
  protocolo: Object.fromEntries(Object.keys(VALORES_DO_PROTOCOLO).map((campo) => [campo, qualquer])),
  pedido: { forcar: textoCheio },
  abertura: { ...CAMPOS_OPCIONAIS.abertura, pedido: qualquer, pedido_seq: qualquer },
  recompra: { arredondamento: qualquer },
  revelacao_semente: { motivo: umDe("prazo") },
};

/** Da linha `protocolo` com `versao: 3` em diante. O motivo do estorno é conferido pela regra 17. */
const CAMPOS_V3 = {
  ...CAMPOS_V2,
  estorno: { ...CAMPOS_V2.estorno, motivo: textoCheio },
  revelacao_pedido: { pedido: textoCheio, pedido_seq: inteiroPositivo, jogador: textoCheio, segredo_pedido: semente },
  pedido_recusado: {
    jogador: textoCheio, chave_idempotencia: textoCheio, pedido: textoCheio, pedido_seq: inteiroPositivo,
    compromisso_pedido: hash64, motivo: umDe("chave_reusada"),
  },
};

const CAMPOS_OPCIONAIS_V3 = {
  ...CAMPOS_OPCIONAIS_V2,
  protocolo: Object.fromEntries(Object.keys(VALORES_DA_VERSAO_3).map((campo) => [campo, qualquer])),
  pedido: { ...CAMPOS_OPCIONAIS_V2.pedido, protocolo: qualquer, compromisso_pedido: qualquer, compromisso_cancelamento: qualquer },
  abertura: { ...CAMPOS_OPCIONAIS_V2.abertura, protocolo: umDe("v1", "v2"), segredo_pedido: qualquer },
  estorno: { segredo_cancelamento: qualquer },
  revelacao_pedido: { via: umDe("resgate"), primeiro_envio_em: (v) => v === null || dataHora(v) },
};

const formulaDe = (dados) => (dados.protocolo === "v2" ? "v2" : "v1");

/** O que a abertura repete do pedido, igual. */
const REPETIDOS_DO_PEDIDO = [
  "jogador", "par", "server_seed_hash", "client_seed", "nonce", "pacote_id", "versao", "tabela_hash", "preco_centavos",
];

function camposSobrando(objeto, conhecidos, prefixo, destino) {
  for (const campo of Object.keys(objeto)) {
    if (!conhecidos.includes(campo)) destino.push(`campo fora do formato: ${prefixo}${campo}`);
  }
}

// ---------------------------------------------------------------------------
// Âncoras
// ---------------------------------------------------------------------------

/** Lê "seq:hash" ou { seq, hash }. Devolve null se estiver malformada. */
export function lerAncora(ancora) {
  let seq;
  let hash;
  if (typeof ancora === "string") {
    const partes = /^\s*(\d{1,15})\s*:\s*([0-9a-fA-F]{64})\s*$/.exec(ancora);
    if (!partes) return null;
    seq = Number(partes[1]);
    hash = partes[2];
  } else if (ehObjeto(ancora)) {
    ({ seq, hash } = ancora);
  }
  if (!inteiroPositivo(seq) || typeof hash !== "string" || !HEX_64_QUALQUER_CAIXA.test(hash)) return null;
  return { seq, hash: hash.toLowerCase() };
}

/** Compara uma âncora com um registro já verificado (usa os hashes recalculados, não os declarados). */
export function conferirAncora(resultado, ancora) {
  const lida = lerAncora(ancora);
  if (!lida) return { seq: null, hash: null, confere: false, mensagem: "âncora malformada: o formato é seq:hash" };
  const { seq, hash } = lida;
  if (!resultado.hashes.has(seq)) {
    const fim = resultado.cabeca.seq;
    const mensagem = fim !== null && seq > fim
      ? `o registro termina na linha ${fim}, mas a âncora prova que a linha ${seq} já existiu: linhas foram cortadas do fim`
      : `a linha ${seq} da âncora não está no registro`;
    return { seq, hash, confere: false, mensagem };
  }
  if (resultado.hashes.get(seq) !== hash) {
    return { seq, hash, confere: false, mensagem: `a linha ${seq} não tem o hash da âncora: o registro foi reescrito até ali` };
  }
  return { seq, hash, confere: true, mensagem: `a linha ${seq} tem o hash da âncora` };
}

// ---------------------------------------------------------------------------
// Provas OpenTimestamps (.ots) e blocos do Bitcoin
// ---------------------------------------------------------------------------

// Os limites são os do programa oficial (menos o tamanho do arquivo, que é nosso): prova hostil não gasta memória nem pilha.
const OTS_CABECALHO = "004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e89294";
const OTS_VERSAO = 1;
const OTS_MAX_ARQUIVO = 64 * 1024;
const OTS_MAX_PROFUNDIDADE = 256;
const OTS_MAX_MENSAGEM = 4096;
const OTS_MAX_ATESTADO = 8192;
const OTS_MAX_ENDERECO = 1000;
const OTS_MAX_BYTES_DE_NUMERO = 7; // 49 bits: cabe exato num Number e sobra para qualquer altura
const OTS_MAX_ALTURA = 2 ** 32 - 1;

const OTS_SHA256 = 0x08;
const OTS_ATESTADO = 0x00;
const OTS_BIFURCACAO = 0xff;
const OTS_PENDENTE = "83dfe30d2ef90c8e";
const OTS_BITCOIN = "0588960d73d71901";

class ErroDeProva extends Error {}

class LeitorDeBytes {
  constructor(bytes) {
    this.bytes = bytes;
    this.posicao = 0;
  }

  acabou() { return this.posicao === this.bytes.length; }

  ler(quantos) {
    if (quantos > this.bytes.length - this.posicao) throw new ErroDeProva("arquivo cortado");
    this.posicao += quantos;
    return this.bytes.subarray(this.posicao - quantos, this.posicao);
  }

  byte() { return this.ler(1)[0]; }

  /** Inteiro sem sinal em base 128, do grupo menos significativo para o mais. */
  numero() {
    let valor = 0;
    for (let i = 0; i < OTS_MAX_BYTES_DE_NUMERO; i++) {
      const b = this.byte();
      valor += (b & 0x7f) * 2 ** (7 * i);
      if (b < 0x80) return valor;
    }
    throw new ErroDeProva("número grande demais");
  }

  trecho(maximo, minimo = 0) {
    const tamanho = this.numero();
    if (tamanho > maximo || tamanho < minimo) throw new ErroDeProva("trecho com tamanho fora do limite");
    return this.ler(tamanho);
  }
}

function juntar(a, b) {
  const tudo = new Uint8Array(a.length + b.length);
  tudo.set(a);
  tudo.set(b, a.length);
  return tudo;
}

/** Operações do formato. `conta` null: a operação existe, mas não a fazemos, e o ramo dela fica sem conclusão. */
const OTS_OPERACOES = new Map([
  [0x02, { conta: async (m) => new Uint8Array(await cripto().digest("SHA-1", m)) }],
  [0x03, { conta: null }], // ripemd160
  [OTS_SHA256, { conta: async (m) => new Uint8Array(await cripto().digest("SHA-256", m)) }],
  [0x67, { conta: null }], // keccak256
  [0xf0, { argumento: true, conta: (m, x) => juntar(m, x) }],
  [0xf1, { argumento: true, conta: (m, x) => juntar(x, m) }],
  [0xf2, { conta: (m) => m.slice().reverse() }],
  [0xf3, { conta: (m) => codificador.encode(paraHex(m)) }],
]);

function lerAtestado(leitor, mensagem) {
  const marca = paraHex(leitor.ler(8));
  const corpo = new LeitorDeBytes(leitor.trecho(OTS_MAX_ATESTADO));
  const atestado = { tipo: "desconhecido", mensagem: mensagem && paraHex(mensagem) };
  if (marca === OTS_PENDENTE) {
    atestado.tipo = "pendente";
    atestado.endereco = String.fromCharCode(...corpo.trecho(OTS_MAX_ENDERECO));
    if (!/^[A-Za-z0-9\-._/:]*$/.test(atestado.endereco)) throw new ErroDeProva("endereço de calendário inválido");
  } else if (marca === OTS_BITCOIN) {
    atestado.tipo = "bitcoin";
    atestado.altura = corpo.numero();
    if (atestado.altura > OTS_MAX_ALTURA) throw new ErroDeProva("altura de bloco grande demais");
  } else return atestado;
  if (!corpo.acabou()) throw new ErroDeProva("sobram bytes no atestado");
  return atestado;
}

/** Um nó da prova: bifurcações e, no fim, um último passo. `mensagem` null = ramo sem conclusão. */
async function lerRamo(leitor, mensagem, profundidade, atestados) {
  if (profundidade >= OTS_MAX_PROFUNDIDADE) throw new ErroDeProva("prova aninhada demais");
  const jaFeitas = new Set();
  for (let ultimo = false; !ultimo;) {
    let marca = leitor.byte();
    if (marca === OTS_BIFURCACAO) marca = leitor.byte();
    else ultimo = true;
    if (marca === OTS_ATESTADO) {
      atestados.push(lerAtestado(leitor, mensagem));
      continue;
    }
    const operacao = OTS_OPERACOES.get(marca);
    // Sem conhecer a marca não se sabe nem onde o ramo dela termina: o arquivo todo fica ilegível.
    if (!operacao) throw new ErroDeProva(`operação que não existe no formato: 0x${HEX_DO_BYTE[marca]}`);
    const argumento = operacao.argumento ? leitor.trecho(OTS_MAX_MENSAGEM, 1) : new Uint8Array(0);
    const nome = `${marca}:${paraHex(argumento)}`;
    if (jaFeitas.has(nome)) throw new ErroDeProva("operação repetida no mesmo ponto");
    jaFeitas.add(nome);
    const nova = mensagem && operacao.conta ? await operacao.conta(mensagem, argumento) : null;
    if (nova && nova.length > OTS_MAX_MENSAGEM) throw new ErroDeProva("mensagem grande demais");
    await lerRamo(leitor, nova, profundidade + 1, atestados);
  }
}

/**
 * Lê um arquivo .ots inteiro. Devolve `resumo` (o SHA-256 carimbado, em hex) e a lista de `atestados`:
 * { tipo: "pendente"|"bitcoin"|"desconhecido", mensagem (hex que chega ao atestado, ou null), altura?, endereco? }.
 * Lança erro se o arquivo não estiver no formato.
 */
export async function lerOts(bytes) {
  if (bytes.length > OTS_MAX_ARQUIVO) throw new ErroDeProva("arquivo grande demais");
  const leitor = new LeitorDeBytes(bytes);
  if (paraHex(leitor.ler(OTS_CABECALHO.length / 2)) !== OTS_CABECALHO) throw new ErroDeProva("não é um arquivo OpenTimestamps");
  if (leitor.byte() !== OTS_VERSAO) throw new ErroDeProva("versão do formato desconhecida");
  if (leitor.byte() !== OTS_SHA256) throw new ErroDeProva("o resumo carimbado não é SHA-256");
  const resumo = leitor.ler(32);
  const atestados = [];
  await lerRamo(leitor, resumo, 0, atestados);
  if (!leitor.acabou()) throw new ErroDeProva("sobram bytes no fim do arquivo");
  return { resumo: paraHex(resumo), atestados };
}

/** `prova` do registro: um .ots em base64. Nunca lança por causa do dado: devolve { problema }. */
async function lerProva(prova) {
  if (!texto(prova) || prova.length > Math.ceil(OTS_MAX_ARQUIVO / 3) * 4) return { problema: "grande demais ou ausente" };
  if (prova.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(prova)) return { problema: "não é base64" };
  try {
    return await lerOts(Uint8Array.from(atob(prova), (c) => c.charCodeAt(0)));
  } catch (e) {
    if (e instanceof ErroDeProva) return { problema: e.message };
    throw e;
  }
}

const inteiroLittleEndian = (bytes) => BigInt(`0x${paraHex(bytes.slice().reverse())}`);

/** Alvo no formato compacto (expoente de 1 byte, mantissa com sinal de 3). Null se não for um alvo possível. */
function alvoDosBits(bits) {
  const expoente = bits >>> 24;
  const mantissa = BigInt(bits & 0x7fffff);
  const alvo = expoente <= 3 ? mantissa >> BigInt(8 * (3 - expoente)) : mantissa << BigInt(8 * (expoente - 3));
  return (bits & 0x800000) !== 0 || alvo === 0n || alvo >= 1n << 256n ? null : alvo;
}

/** Cabeçalho de bloco do Bitcoin: 80 bytes em hex. Null se malformado. */
export async function lerCabecalho(hex) {
  if (!texto(hex) || !HEX_160.test(hex)) return null;
  const bytes = deHex(hex);
  const visao = new DataView(bytes.buffer);
  const uma = await cripto().digest("SHA-256", bytes);
  const hash = new Uint8Array(await cripto().digest("SHA-256", uma));
  return {
    raiz: paraHex(bytes.subarray(36, 68)),
    tempo: visao.getUint32(68, true) * 1000,
    alvo: alvoDosBits(visao.getUint32(72, true)),
    hash: inteiroLittleEndian(hash),
  };
}

// ---------------------------------------------------------------------------
// Recibos assinados
// ---------------------------------------------------------------------------

const RECIBO_COMPACTO_MAX = 2000;
const textoAssinado = (seq, hash) => `pacotes-de-cartas/v2/linha/${seq}:${hash}`;

/**
 * Lê "seq:hash:assinatura:chave", com ou sem ":segredo" (ou ":c" e a chave de cancelamento) no fim, o objeto
 * { linha, assinatura, chave_publica, segredo_pedido? ou segredo_cancelamento? } ou o JSON dele em texto.
 * Devolve { seq, hash, assinatura, chave, segredo, cancelamento, linha } (os três últimos podem ser null), ou null se
 * estiver malformado. Com o segredo e a chave de cancelamento juntos, também é null: o aparelho nunca entrega os dois.
 */
export function lerRecibo(recibo) {
  let lido = recibo;
  if (typeof recibo === "string") {
    // A forma compacta é curta: num texto enorme, nem tenta separar.
    const partes = recibo.length <= RECIBO_COMPACTO_MAX ? recibo.trim().split(/\s*:\s*/) : [];
    if ((partes.length === 4 || partes.length === 5) && /^\d{1,15}$/.test(partes[0])) {
      const [seq, hash, assinatura, chave, quinto] = partes;
      const cancela = /^c[0-9a-f]{64}$/i.test(quinto ?? "");
      lido = { seq: Number(seq), hash, assinatura, chave, segredo: cancela ? null : quinto, cancelamento: cancela ? quinto.slice(1) : null };
    } else {
      try {
        lido = JSON.parse(recibo);
      } catch {
        return null;
      }
    }
  }
  if (!ehObjeto(lido)) return null;
  const linha = ehObjeto(lido.linha) ? lido.linha : null;
  const { seq, hash } = linha ?? lido;
  const { assinatura } = lido;
  const chave = lido.chave_publica ?? lido.chave;
  const segredo = lido.segredo_pedido ?? lido.segredo ?? null;
  if (!inteiroPositivo(seq) || !semente(hash) || !semente(chave)) return null;
  if (!texto(assinatura) || !HEX_128_QUALQUER_CAIXA.test(assinatura)) return null;
  if (segredo !== null && !semente(segredo)) return null;
  const cancelamento = lido.segredo_cancelamento ?? lido.cancelamento ?? null;
  if (cancelamento !== null && (segredo !== null || !semente(cancelamento))) return null;
  return {
    seq, hash: hash.toLowerCase(), assinatura: assinatura.toLowerCase(), chave: chave.toLowerCase(),
    segredo: segredo?.toLowerCase() ?? null, cancelamento: cancelamento?.toLowerCase() ?? null, linha,
  };
}

/** Vários recibos num texto só: um por linha, ou JSON (um recibo ou uma lista). Os ilegíveis ficam na lista como vieram. */
export function separarRecibos(conteudo) {
  try {
    const lido = JSON.parse(conteudo);
    return Array.isArray(lido) ? lido : [lido];
  } catch {
    return conteudo.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  }
}

// RFC 8032, teste 1 (mensagem vazia): se nem este confere, o ambiente é que não sabe Ed25519.
const ED25519_CONHECIDO = {
  chave: "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
  assinatura: "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
};

async function conferirEd25519({ chave, assinatura }, mensagem) {
  try {
    const importada = await cripto().importKey("raw", deHex(chave), { name: "Ed25519" }, false, ["verify"]);
    return await cripto().verify({ name: "Ed25519" }, importada, deHex(assinatura), codificador.encode(mensagem)) === true;
  } catch {
    return false;
  }
}

/** true, false ou null (este ambiente não confere Ed25519). */
async function conferirAssinatura(recibo) {
  if (!await conferirEd25519(ED25519_CONHECIDO, "")) return null;
  return conferirEd25519(recibo, textoAssinado(recibo.seq, recibo.hash));
}

/** Resultado -> o que ele guarda por dentro: { pedidos (com semente e tabela prontas), sementes (hash -> hex), referencia (ms) }. */
const porDentroDe = new WeakMap();

/**
 * A carta que sai de um pedido v2 com o segredo do jogador: { carta, valorCentavos, falta }.
 * `falta` diz por que não dá para saber: "semente" (ainda não revelada), "perdida" ou "invalida".
 * `chave` é a da semente que a pessoa colou, para quando o registro ainda não a tem.
 */
async function cartaComSegredo(pedido, segredo, chave) {
  const par = pedido.par && { ...pedido.par, chave: pedido.par.chave ?? chave };
  const sorteio = await refazerSorteio({ ...pedido, par }, pedido.linha.dados, segredo);
  if (sorteio) return { carta: sorteio.carta, valorCentavos: pedido.tabela.pronta.valorPorCarta.get(sorteio.carta), falta: null };
  const falta = pedido.par?.revelacao ? "invalida" : pedido.par?.perdido ? "perdida" : "semente";
  return { carta: null, valorCentavos: null, falta };
}

/** Centavos como "R$ 9,90". */
export function emReais(centavos) {
  return Number.isSafeInteger(centavos) ? `R$ ${(centavos / 100).toFixed(2).replace(".", ",")}` : "valor inválido";
}

/** Uma duração para ler: "3 dias e 4 h", "2 h e 5 min", "12 min" ou "40 s". */
export function duracao(segundos) {
  if (!Number.isFinite(segundos) || segundos < 0) return "tempo desconhecido";
  const partes = [[86400, "dia", "dias"], [3600, "h", "h"], [60, "min", "min"], [1, "s", "s"]];
  const i = Math.max(0, partes.findIndex(([tamanho]) => segundos >= tamanho));
  if (segundos < 1) return "0 s";
  const em = ([tamanho, um, varios], resto) => { const n = Math.floor(resto / tamanho); return `${n} ${n === 1 ? um : varios}`; };
  const resto = segundos % partes[i][0];
  return em(partes[i], segundos) + (i < 2 && resto >= partes[i + 1][0] ? ` e ${em(partes[i + 1], resto)}` : "");
}

const SEM_CARTA = {
  semente: "A carta só dá para saber quando a casa revelar a semente deste par",
  perdida: "Não dá para saber a carta: a casa declarou perdida a semente deste par",
  invalida: "Não dá para saber a carta: falta uma semente ou uma tabela válida",
};
const AVISO_DE_DEMONSTRACAO = "É compra de demonstração: a carta é escolhida, não sorteada. Se você não pediu demonstração, a casa trapaceou";
const falaDaCarta = (c) => (c.falta ? SEM_CARTA[c.falta] : `Com ele, a carta seria ${c.carta}, de ${mostrar(c.valorCentavos)} centavos`);

/**
 * Compara um recibo com um registro já verificado. O segredo, se vier, é usado aqui e não volta no resultado.
 * `confere`: true, false, ou null quando nada depõe contra ele, mas não deu para conferir a assinatura.
 * `estado` diz mais:
 *   "confere"       a linha está lá, e o pedido (se for um) teve desfecho
 *   "cancelado"     confere, e o pedido foi cancelado com a chave que só quem comprou tinha
 *   "em_aberto"     confere, e o pedido ainda espera desfecho
 *   "devida"        o pedido está em aberto há mais de 15 minutos, e o jogador tem o segredo (confere: false; não é erro do
 *                   registro). `devida` traz { pedidoSeq, jogador, desde, haS, precoCentavos, carta, valorCentavos, falta, assinaturaConferida }
 *   "devolucao_devida"  o mesmo, mas o jogador tem a chave de cancelamento, e o que a casa deve é o preço (confere: false).
 *                   `devida` traz os mesmos campos, com `devolucao: true` e carta, valorCentavos e falta em null
 *   "nao_confere"   confere: false
 *   "sem_conferir"  confere: null
 * `haS` é há quantos segundos o pedido está em aberto (null se não está).
 * `demonstracao` é true se a linha é de compra de demonstração: a carta é escolhida, e a mensagem diz isso.
 */
export function conferirRecibo(resultado, recibo) {
  return julgarRecibo(resultado, lerRecibo(recibo));
}

async function julgarRecibo(resultado, lido, chave = null) {
  if (!lido) {
    return { seq: null, hash: null, confere: false, estado: "nao_confere", demonstracao: false, mensagem: "recibo malformado: o formato é seq:hash:assinatura:chave, com ou sem :segredo ou :c<chave de cancelamento>", desfechoSeq: null, haS: null };
  }
  const { seq, hash } = lido;
  const eALinha = resultado.hashes.get(seq) === hash; // só fala do pedido se a linha do registro for a do recibo
  const pedido = resultado.pedidos.get(seq);
  const desfechoSeq = eALinha ? pedido?.desfechoSeq ?? null : null;
  const { pedidos, referencia } = porDentroDe.get(resultado) ?? {};
  const porDentro = pedidos?.get(seq);
  const haS = eALinha && porDentro && !porDentro.desfecho ? segundosEntre(porDentro.linha.tempo, referencia) : null;
  const demonstracao = eALinha
    && Boolean(porDentro?.comForcar || porDentro?.desfecho?.linha.dados.forcada === true || resultado.aberturas.get(seq)?.forcada);
  const responder = (confere, estado, mensagem) => ({
    seq, hash, confere, estado, demonstracao, mensagem: mensagem + (demonstracao ? `. ${AVISO_DE_DEMONSTRACAO}` : ""), desfechoSeq, haS,
  });

  if (lido.linha) {
    const calculado = await hashLinha(lido.linha).catch(() => null);
    if (calculado !== hash) return responder(false, "nao_confere", `o conteúdo da linha ${seq} no recibo não dá o hash dela: o recibo foi alterado`);
  }
  const assinada = await conferirAssinatura(lido);
  if (assinada === false) return responder(false, "nao_confere", `a assinatura do recibo da linha ${seq} não confere: ele não prova nada`);
  const ressalva = assinada === null ? " (sem conferir a assinatura: este ambiente não sabe Ed25519)" : "";
  const acusar = (mensagem) => responder(false, "nao_confere", mensagem + ressalva);

  if (!resultado.chaves.some((c) => c.chave === lido.chave)) {
    return acusar(`a chave do recibo da linha ${seq} não está em nenhuma linha protocolo: ou o recibo não é da casa, ou o registro foi refeito com outra chave`);
  }
  if (!resultado.hashes.has(seq)) return acusar(`a casa assinou a linha ${seq}, mas ela não está no registro: foi apagada`);
  if (!eALinha) return acusar(`a casa assinou a linha ${seq} com outro conteúdo: ela foi trocada depois`);

  // Daqui em diante a linha é a que a casa assinou. O segredo só conta se for mesmo o deste pedido.
  const v2 = porDentro?.formula === "v2";
  const segredoServe = lido.segredo !== null && v2 && await sha256Hex(deHex(lido.segredo)) === porDentro.compromisso;
  const chaveServe = lido.cancelamento !== null && v2 && await sha256Hex(deHex(lido.cancelamento)) === porDentro.compromissoCancelamento;
  const sobra = lido.segredo !== null && !segredoServe ? ". O segredo colado não é o deste pedido e foi ignorado"
    : lido.cancelamento !== null && !chaveServe ? ". A chave de cancelamento colada não é a deste pedido e foi ignorada" : "";
  const carta = segredoServe ? await cartaComSegredo(porDentro, lido.segredo, chave) : null;
  const falaDele = carta ? `. ${falaDaCarta(carta)}` : (porDentro ? cartaQueSairia(porDentro) : "") + sobra;

  if (pedido?.estado === "sem_desfecho") {
    return acusar(`o pedido da linha ${seq} ficou sem abertura e sem estorno: a casa aceitou a compra e se calou${falaDele}`);
  }
  if (pedido?.estado === "aberto" && carta && haS * 1000 > PRAZO_DESFECHO_MS) {
    const noRegistro = porDentro.revelacao ? `. O segredo já está no registro, na linha ${porDentro.revelacao.seq}, e a casa tem 15 minutos depois dela` : ". Peça a carta na página de resgate do jogo";
    return {
      ...responder(false, "devida", `a casa assinou o pedido da linha ${seq} há ${duracao(haS)} e ainda deve a carta. ${falaDaCarta(carta)}${noRegistro}${ressalva}`),
      devida: { pedidoSeq: seq, jogador: pedido.jogador, desde: pedido.criadoEm, haS, precoCentavos: pedido.precoCentavos, ...carta, assinaturaConferida: assinada === true },
    };
  }
  // Com o segredo certo já no registro, a compra não pode mais ser cancelada: o que a casa deve é a carta.
  const semVolta = Boolean(chaveServe && porDentro.segredo);
  if (pedido?.estado === "aberto" && chaveServe && !semVolta && haS * 1000 > PRAZO_DESFECHO_MS) {
    return {
      ...responder(false, "devolucao_devida", `a casa assinou o pedido da linha ${seq} há ${duracao(haS)}, a chave de cancelamento é a dele, e a casa ainda deve devolver o preço pago, ${emReais(pedido.precoCentavos)}. Peça a devolução na página de resgate do jogo${ressalva}`),
      devida: { pedidoSeq: seq, jogador: pedido.jogador, desde: pedido.criadoEm, haS, precoCentavos: pedido.precoCentavos,
        carta: null, valorCentavos: null, falta: null, devolucao: true, assinaturaConferida: assinada === true },
    };
  }
  if (pedido?.estado === "abertura" && chaveServe && !semVolta) {
    return acusar(`você tem a chave de cancelamento, e a casa abriu o pedido da linha ${seq} na linha ${desfechoSeq} sem o segredo certo`);
  }
  // No sorteio v2 a casa não tem como devolver o dinheiro sem ser acusada, a não ser que o jogador tenha cancelado.
  const cancelado = pedido?.estado === "estorno" && porDentro.desfecho.cancelado;
  if (pedido?.estado === "estorno" && !cancelado && (v2 || porDentro.desfecho.culpas.length > 0)) {
    return acusar(`a casa devolveu o dinheiro do pedido da linha ${seq} na linha ${desfechoSeq}, ${chaveServe ? "mas não como o cancelamento que a sua chave prova" : "em vez de entregar a carta"}${falaDele}`);
  }
  if (pedido?.estado === "abertura" && carta?.carta) {
    const registrada = simples(porDentro.desfecho.cartaRegistrada);
    if (carta.carta !== registrada) return acusar(`com o seu segredo, o pedido da linha ${seq} dá a carta ${carta.carta}, mas a abertura da linha ${desfechoSeq} diz ${mostrar(registrada)}`);
  }
  if (assinada === null) {
    return responder(null, "sem_conferir", `a linha ${seq} está no registro, mas a assinatura do recibo não pôde ser conferida: este ambiente não sabe Ed25519${sobra}`);
  }
  const esperaPeloSegredo = `: falta o segredo chegar à casa${carta ? "" : ". Com o segredo junto do recibo, dá para saber se a casa deve a carta"}`;
  const desfechos = {
    abertura: `; a abertura dele é a linha ${desfechoSeq}${semVolta ? ", feita com o segredo da compra, então a chave de cancelamento já não vale" : ""}`,
    estorno: cancelado
      ? `; quem comprou cancelou o pedido, e o dinheiro voltou na linha ${desfechoSeq}. A chave de cancelamento, que só o aparelho tinha, confere`
      : `; o pedido foi estornado na linha ${desfechoSeq}`,
    aberto: `; o pedido está em aberto${haS === null ? "" : ` há ${duracao(haS)}`}${semVolta ? `. O segredo já está no registro, na linha ${porDentro.revelacao.seq}: a compra não pode mais ser cancelada, e a casa deve a carta`
      : chaveServe ? ", dentro do prazo para a casa devolver o preço" : v2 && !porDentro.revelacao ? esperaPeloSegredo : ", dentro do prazo"}`,
  };
  return responder(true, cancelado ? "cancelado" : pedido?.estado === "aberto" ? "em_aberto" : "confere",
    `a linha ${seq} está no registro como a casa assinou${desfechos[pedido?.estado] ?? ""}${sobra}`);
}

// ---------------------------------------------------------------------------
// Resgate: a compra refeita só com o que o jogador guardou
// ---------------------------------------------------------------------------

const FORMATO_DO_RESGATE = "pacotes-de-cartas/resgate/1";
const RESGATE_MAX_TEXTO = 10_000_000;
const RESGATE_MAX_COMPRAS = 5000;

/** Uma ou várias sementes, em texto (separadas por espaço, vírgula ou linha) ou em lista. Devolve { validas, ilegiveis }. */
export function lerSementes(sementes) {
  const lista = Array.isArray(sementes) ? sementes : texto(sementes) ? sementes.split(/[\s,;]+/).filter(Boolean) : sementes == null ? [] : [sementes];
  const validas = lista.filter(semente).map((s) => s.toLowerCase());
  return { validas, ilegiveis: lista.length - validas.length };
}

/** O texto de resgate já lido, ou { problema }. Nenhuma mensagem repete pedaço do texto: ele tem segredos. */
function lerResgate(conteudo) {
  let lido = conteudo;
  if (texto(conteudo)) {
    if (conteudo.length > RESGATE_MAX_TEXTO) return { problema: "o texto é grande demais para ser um texto de resgate" };
    if (!conteudo.trim()) return { problema: "o texto está vazio" };
    try {
      lido = JSON.parse(conteudo.replace(/^\uFEFF/, ""));
    } catch {
      if (lerRecibo(conteudo)) return { problema: "isto é um recibo, não um texto de resgate" };
      return { problema: "o texto não é JSON válido: ele pode ter sido cortado ou colado pela metade" };
    }
  }
  if (!ehObjeto(lido)) return { problema: "isto não é um texto de resgate" };
  if (lido.formato !== FORMATO_DO_RESGATE) {
    if (texto(lido.formato) && lido.formato.startsWith("pacotes-de-cartas/resgate/")) return { problema: "a versão deste texto de resgate não é a que este verificador conhece (1)" };
    return { problema: lerRecibo(lido) ? "isto é um recibo, não um texto de resgate" : "isto não é um texto de resgate: falta o campo formato, ou ele diz outra coisa" };
  }
  if (!Array.isArray(lido.compras)) return { problema: "o texto de resgate não tem a lista de compras" };
  if (lido.compras.length === 0) return { problema: "o texto de resgate não tem nenhuma compra" };
  if (lido.compras.length > RESGATE_MAX_COMPRAS) return { problema: `o texto tem mais de ${RESGATE_MAX_COMPRAS} compras: divida em partes` };
  return { lido };
}

/**
 * Modo resgate: refaz cada compra de um texto de resgate, sem rede e, se for o caso, sem registro.
 *   registro   o resultado de verificarRegistro, ou a lista de linhas
 *   semente    uma ou várias, em hex: cada uma só vale para a compra que a prometeu
 * Devolve { problema, casa, compras, avisos }. `problema` (texto ou null) diz por que o texto inteiro não serve. Cada compra é
 *   { pedidoSeq, estado, carta, valorCentavos, motivos, situacaoNoRegistro, demonstracao, assinaturaConferida }
 *   estado "carta"          tudo bate, e a carta é esta
 *          "falta_semente"  tudo bate, e falta só a semente da casa: a compra continua valendo
 *          "invalido"       algo não bate; `motivos` diz o quê
 *   Na compra que veio com segredo_cancelamento no lugar do segredo, que dispensa tabela e semente e traz também precoCentavos:
 *          "devolucao_devida"  tudo bate, e a casa deve devolver o preço
 *          "devolvida"         tudo bate, e o registro mostra que o preço já voltou
 *   situacaoNoRegistro      null sem registro, ou { estado, confere, mensagem, desfechoSeq, haS }, como em conferirRecibo
 * Dado malformado nunca vira exceção, e o segredo não volta no resultado.
 */
export async function conferirResgate(conteudo, { registro, semente: coladas } = {}) {
  cripto();
  const resposta = { problema: null, casa: null, compras: [], avisos: [] };
  const { lido, problema } = lerResgate(conteudo);
  if (problema) return { ...resposta, problema };
  resposta.casa = texto(lido.casa) ? lido.casa.slice(0, 300) : null;

  const resultado = Array.isArray(registro) ? await verificarRegistro(registro) : registro ?? null;
  const { validas, ilegiveis } = lerSementes(coladas);
  if (ilegiveis > 0) resposta.avisos.push("a semente colada está ilegível: ela tem 64 caracteres, de 0 a 9 e de a a f");
  if (!resultado) resposta.avisos.push("sem registro, não dá para conferir se a chave que assinou é a da casa nem o que aconteceu com a compra");
  if (lido.compras.some((c) => { const { segredo, cancelamento } = chavesDaCompra(c); return segredo !== null && cancelamento !== null; })) {
    resposta.avisos.push("não mostre este texto a ninguém: uma compra traz o segredo e a chave de cancelamento, e quem vê os dois escolhe entre a carta e o dinheiro");
  }
  const sementes = new Map(porDentroDe.get(resultado)?.sementes);
  for (const s of validas) sementes.set(await sha256Hex(deHex(s)), s);
  const contexto = { resultado, sementes, colou: validas.length > 0, tabelas: ehObjeto(lido.tabelas) ? lido.tabelas : {}, prontas: new Map() };
  await emLotes([...lido.compras.keys()], async (i) => { resposta.compras[i] = await resgatarCompra(lido.compras[i], contexto); });
  return resposta;
}

/** A tabela do texto com este hash, conferida uma vez só: { pronta } ou { motivo }. */
function tabelaDoResgate(hash, { tabelas, prontas }) {
  if (!prontas.has(hash)) prontas.set(hash, (async () => {
    if (!Object.hasOwn(tabelas, hash)) return { motivo: "falta no texto a tabela de chances desta compra" };
    const tabela = tabelas[hash];
    if (await hashTabela(tabela).catch(() => null) !== hash) return { motivo: "a tabela de chances do texto não é a da compra: o SHA-256 dela é outro" };
    const pronta = prepararTabela(tabela);
    return pronta.sorteavel ? { pronta, tabela } : { motivo: "a tabela de chances não serve para sortear" };
  })());
  return prontas.get(hash);
}

/** O que a compra traz de secreto, onde quer que esteja: { segredo, cancelamento }, null se ausente. Os valores ainda não foram conferidos. */
function chavesDaCompra(compra) {
  const achar = (campo) => compra?.[campo] ?? compra?.recibo?.[campo] ?? null;
  return { segredo: achar("segredo_pedido"), cancelamento: achar("segredo_cancelamento") };
}

/** A devolução de uma compra que o jogador cancelou: a casa deve o preço, já devolveu, ou não há mais o que devolver. */
function julgarDevolucao(saida, preco, { resultado, recibo }) {
  const doRegistro = resultado?.hashes.get(recibo.seq) === recibo.hash ? porDentroDe.get(resultado)?.pedidos.get(recibo.seq) : null;
  const { desfecho } = doRegistro ?? {};
  saida.precoCentavos = preco;
  if (doRegistro?.segredo) {
    saida.motivos.push(desfecho?.tipo === "abertura"
      ? `esta compra já virou carta, na linha ${desfecho.linha.seq} do registro, com o segredo dela: não há o que devolver`
      : "o segredo desta compra já está no registro: ela não pode mais ser cancelada, e a casa deve a carta");
    return;
  }
  const devolveu = desfecho?.tipo === "estorno" ? desfecho.linha.dados : null;
  if (devolveu && devolveu.valor_centavos === preco && devolveu.jogador === doRegistro.linha.dados.jogador) {
    saida.estado = "devolvida";
    saida.motivos.push(`a casa já devolveu o preço pago, ${emReais(preco)}, na linha ${desfecho.linha.seq} do registro`);
    return;
  }
  saida.estado = "devolucao_devida";
  saida.motivos.push(devolveu
    ? `a casa deve devolver o preço pago, ${emReais(preco)}, e a devolução da linha ${desfecho.linha.seq} do registro não é essa: o valor ou o jogador é outro`
    : `a casa deve devolver o preço pago, ${emReais(preco)}${saida.situacaoNoRegistro?.estado === "em_aberto" ? ". Ela ainda está dentro dos 15 minutos que tem para isso" : ""}`);
}

async function resgatarCompra(compra, contexto) {
  const { resultado, sementes, colou } = contexto;
  const saida = { pedidoSeq: null, estado: "invalido", carta: null, valorCentavos: null, motivos: [], situacaoNoRegistro: null, demonstracao: false, assinaturaConferida: false };
  const { motivos } = saida;
  const linha = ehObjeto(compra?.recibo?.linha) ? compra.recibo.linha : null;
  if (!linha) {
    motivos.push("a compra não tem o recibo com a linha do pedido");
    return saida;
  }
  if (inteiroPositivo(linha.seq)) saida.pedidoSeq = linha.seq;

  // 1. a linha é a que a casa assinou
  const recibo = lerRecibo({ linha, assinatura: compra.recibo.assinatura, chave_publica: compra.recibo.chave_publica });
  let assinada = false;
  if (!recibo) motivos.push("o recibo está malformado: falta o número, o hash, a assinatura ou a chave, ou um deles não está no formato");
  else {
    const calculado = await hashLinha(linha).catch(() => null);
    if (calculado !== recibo.hash) motivos.push("a linha do pedido foi alterada: o conteúdo não dá o hash dela");
    assinada = await conferirAssinatura(recibo);
    if (assinada === false) motivos.push("a assinatura do recibo não confere: ele não prova nada");
    saida.assinaturaConferida = assinada === true;
  }

  // 2. é um pedido v2 inteiro, e o segredo (ou a chave de cancelamento) é o dele
  const d = ehObjeto(linha.dados) ? linha.dados : {};
  const pedidoInteiro = linha.tipo === "pedido" && Object.entries(CAMPOS_V3.pedido).every(([campo, valido]) => Object.hasOwn(d, campo) && valido(d[campo]));
  if (linha.tipo !== "pedido") motivos.push("a linha do recibo não é a de um pedido");
  else if (!pedidoInteiro) motivos.push("a linha do pedido está incompleta ou com campo inválido");
  else if (d.protocolo !== "v2") motivos.push("o pedido é do sorteio antigo, sem segredo: não há o que resgatar");
  else if (!hash64(d.compromisso_pedido)) motivos.push("o pedido não tem o compromisso do segredo");
  const chaves = chavesDaCompra(compra);
  const asDuas = chaves.segredo !== null && chaves.cancelamento !== null;
  const cancela = !asDuas && chaves.cancelamento !== null;
  const cancelamento = cancela && semente(chaves.cancelamento) ? chaves.cancelamento.toLowerCase() : null;
  const segredo = !asDuas && semente(compra.segredo_pedido) ? compra.segredo_pedido.toLowerCase() : null;
  if (asDuas) motivos.push("a compra traz o segredo e a chave de cancelamento, e só uma das duas pode ser entregue. Não mostre este texto a ninguém");
  else if (cancela) {
    if (!cancelamento) motivos.push("a chave de cancelamento está malformada");
    else if (await sha256Hex(deHex(cancelamento)) !== d.compromisso_cancelamento) motivos.push("a chave de cancelamento não é a desta compra: o SHA-256 dela não é o prometido no pedido");
  } else if (!segredo) motivos.push("o segredo da compra falta ou está malformado");
  else if (hash64(d.compromisso_pedido) && await sha256Hex(deHex(segredo)) !== d.compromisso_pedido) motivos.push("o segredo não é o desta compra: o SHA-256 dele não é o prometido no pedido");

  // 3. a tabela é a da compra (para devolver o preço, ela não faz falta)
  let pronta = null;
  if (!cancela && hash64(d.tabela_hash)) {
    const achada = await tabelaDoResgate(d.tabela_hash, contexto);
    if (achada.motivo) motivos.push(achada.motivo);
    else if (achada.tabela.pacote_id !== d.pacote_id || achada.tabela.versao !== d.versao || achada.tabela.preco_centavos !== d.preco_centavos) {
      motivos.push("a tabela de chances é de outro pacote, outra versão ou outro preço, não os do pedido");
    } else pronta = achada.pronta;
  }

  // 4 e 5. com a semente certa, a carta
  const daCasa = sementes.get(d.server_seed_hash);
  const chave = daCasa ? await importarChaveHmac(deHex(daCasa)) : null;
  if (resultado && recibo) {
    const { estado, confere, mensagem, desfechoSeq, haS } = await julgarRecibo(resultado, { ...recibo, segredo, cancelamento }, chave);
    saida.situacaoNoRegistro = { estado, confere, mensagem, desfechoSeq, haS };
  }
  if (motivos.length === 0) {
    if (cancela) julgarDevolucao(saida, d.preco_centavos, { resultado, recibo });
    else if (chave) {
      const sorteio = await sortear(chave, pronta, { ...d, protocolo: "v2", segredo_pedido: segredo });
      Object.assign(saida, { estado: "carta", carta: sorteio.carta, valorCentavos: pronta.valorPorCarta.get(sorteio.carta) });
    } else {
      saida.estado = "falta_semente";
      if (colou) motivos.push("a semente colada não é a desta compra");
      motivos.push(`falta só a semente da casa${saida.situacaoNoRegistro?.estado === "cancelado" ? "" : ", e a compra continua valendo"}`);
    }
    if (assinada === null) motivos.push("a assinatura não pôde ser conferida: este ambiente não sabe Ed25519");
    if (compra.primeiro_envio_em != null && !dataHora(compra.primeiro_envio_em)) motivos.push("a hora do primeiro envio está ilegível. Ela não muda a conta");
  }
  if (Object.hasOwn(d, "forcar")) {
    saida.demonstracao = true;
    motivos.push(AVISO_DE_DEMONSTRACAO);
  }
  return saida;
}

// ---------------------------------------------------------------------------
// Verificação do registro inteiro
// ---------------------------------------------------------------------------

async function emLotes(itens, tarefa, aoAvancar) {
  for (let i = 0; i < itens.length; i += TAMANHO_DO_LOTE) {
    await Promise.all(itens.slice(i, i + TAMANHO_DO_LOTE).map(tarefa));
    aoAvancar?.(Math.min(i + TAMANHO_DO_LOTE, itens.length), itens.length);
  }
}

/** Contas pesadas de uma linha, que não dependem das outras. Nunca lança por causa do dado. */
async function preprocessar(linha) {
  const pre = {};
  if (!ehObjeto(linha)) return pre;
  try {
    pre.hash = await hashLinha(linha);
  } catch (e) {
    pre.falhaNoHash = e instanceof RangeError ? "dados aninhados demais" : e.message;
  }
  if (!ehObjeto(linha.dados)) return pre;
  if (linha.tipo === "publicacao_tabela") {
    pre.tabela = prepararTabela(linha.dados.tabela);
    try {
      pre.hashTabela = await hashTabela(linha.dados.tabela);
    } catch {
      pre.hashTabela = null;
    }
  }
  if (linha.tipo === "revelacao_semente" && semente(linha.dados.server_seed)) {
    const bytes = deHex(linha.dados.server_seed);
    pre.hashSemente = await sha256Hex(bytes);
    pre.chave = await importarChaveHmac(bytes);
  }
  if (semente(linha.dados.segredo_pedido)) pre.hashSegredo = await sha256Hex(deHex(linha.dados.segredo_pedido));
  if (semente(linha.dados.segredo_cancelamento)) pre.hashCancelamento = await sha256Hex(deHex(linha.dados.segredo_cancelamento));
  if (linha.tipo === "ancora_diaria" || linha.tipo === "ancora_confirmada") {
    pre.prova = await lerProva(linha.dados.prova);
    pre.bloco = await lerCabecalho(linha.dados.cabecalho);
  }
  return pre;
}

/**
 * Texto de um registro guardado em arquivo: JSON (lista de linhas, { linhas } ou uma linha só) ou JSONL.
 * Linha ilegível de JSONL vira null: a verificação acusa e segue. Lança erro se nada for legível.
 */
export function lerRegistroEmTexto(conteudo) {
  const limpo = conteudo.replace(/^\uFEFF/, "");
  let inteiro;
  try {
    inteiro = JSON.parse(limpo);
  } catch {
    let validas = 0;
    const linhas = limpo.split(/\r?\n/).filter((l) => l.trim()).map((l) => {
      try {
        const lida = JSON.parse(l);
        validas++;
        return lida;
      } catch {
        return null;
      }
    });
    if (validas === 0) throw new Error("o arquivo não é JSON nem JSONL");
    return linhas;
  }
  if (Array.isArray(inteiro)) return inteiro;
  if (Array.isArray(inteiro?.linhas)) return inteiro.linhas;
  if (ehObjeto(inteiro) && "seq" in inteiro) return [inteiro];
  throw new Error("o arquivo não tem uma lista de linhas do registro");
}

/** `agora` em ms ou Date. Null se ausente ou inválido. */
function lerAgora(agora) {
  const ms = agora instanceof Date ? agora.getTime() : agora;
  return Number.isFinite(ms) ? ms : null;
}

/**
 * Verifica o registro inteiro. Dado malformado vira erro na lista, nunca exceção.
 * Opções:
 *   ancoras              ["seq:hash"] ou [{seq, hash}]
 *   recibos              ["seq:hash:assinatura:chave[:segredo]"] ou [{linha, assinatura, chave_publica, segredo_pedido?}]
 *   agora                ms ou Date: a hora contra a qual os prazos são medidos (ausente = hora da última linha)
 *   aoProgredir          (fase, feito, total)
 *   trabalhoMinimoBits   zeros à esquerda exigidos no hash do bloco do Bitcoin (padrão 76; menos que isso, só em teste)
 *
 * contagens.aberturas = recalculadas + aguardando + semProva + forcadas + impossiveis:
 *   recalculadas  sorteios de verdade com a conta refeita (batendo ou não)
 *   aguardando    par ainda não revelado
 *   semProva      par declarado perdido: ninguém nunca vai poder refazer a conta (inclui as demonstrações dele)
 *   forcadas      demonstrações (a parte já revelada está em forcadasRecalculadas)
 *   impossiveis   falta semente, segredo ou tabela válida para refazer a conta
 *
 * Sempre no resultado, em ordem do registro e sem limite de tamanho:
 *   pedidosAbertos   [{ pedidoSeq, jogador, desde, haS, segredoNoRegistro }]   segredoNoRegistro é null no sorteio v1, que não tem segredo
 *   cancelamentos    [{ pedidoSeq, estornoSeq, jogador, valorCentavos, motivo }]   todo estorno, legítimo ou não
 *   contagens.resgates   { total, maiorEsperaS }   da compra à carta, só dos pedidos cujo segredo veio pela página de resgate
 *
 * `ok` é false com qualquer erro e também com carta ou devolução devida (recibo com segredo ou com a chave de
 * cancelamento), que aparece em `devidas` e não em `erros`.
 */
export async function verificarRegistro(linhas, { ancoras = [], recibos = [], agora, aoProgredir, trabalhoMinimoBits = TRABALHO_MINIMO_BITS } = {}) {
  cripto(); // falta de ambiente é a única exceção: não é defeito do registro
  const lista = Array.isArray(linhas) ? linhas : [];
  const v = new Verificacao(trabalhoMinimoBits);

  if (!Array.isArray(linhas)) v.anotar(null, "formato", "o registro não é uma lista de linhas");
  else if (lista.length === 0) v.anotar(null, "formato", "o registro está vazio: não há o que conferir");

  const pre = new Array(lista.length);
  await emLotes([...lista.keys()], async (i) => { pre[i] = await preprocessar(lista[i]); },
    aoProgredir && ((f, t) => aoProgredir("hashes", f, t)));

  for (let i = 0; i < lista.length; i++) {
    v.conferirEstornoDeCima(lista[i]);
    v.lerLinha(lista[i], pre[i], i);
  }

  const contas = [...v.aberturas, ...v.pedidos.filter((p) => p.desfecho?.tipo !== "abertura")];
  await emLotes(contas, (c) => (c.linha.tipo === "pedido" ? v.recalcularPedido(c) : v.recalcular(c)),
    aoProgredir && ((f, t) => aoProgredir("sorteios", f, t)));

  v.conferirPerdasDesmentidas();
  v.conferirPrazos(lerAgora(agora));
  return v.concluir(lista, Array.isArray(ancoras) ? ancoras : [ancoras], Array.isArray(recibos) ? recibos : [recibos]);
}

/** Entre dois instantes que podem faltar: só é "passou do prazo" quando dá para medir. */
const passou = (de, ate, prazo) => de !== null && ate !== null && ate - de > prazo;

class Verificacao {
  constructor(trabalhoMinimoBits) {
    this.trabalhoMinimoBits = trabalhoMinimoBits;
    this.erros = [];
    this.avisos = [];
    this.anterior = null; // { seq, hash, tempo } da linha de cima, até onde deu para ler
    this.hashes = new Map(); // seq -> hash recalculado
    this.tempos = new Map(); // seq -> criado_em
    this.jogadores = new Map();
    this.pacotes = new Map(); // pacote_id -> { ultimaVersao, tabelas[], ultimaConferencia }
    this.tabelasPorHash = new Map();
    this.compromissos = new Map(); // server_seed_hash -> seq de quem usou primeiro
    this.aberturas = [];
    this.aberturasPorSeq = new Map();
    this.idsDeAbertura = new Map();
    this.diasDePreco = new Set();
    this.precosAvisados = new Set();
    this.contagemTabelas = 0;
    this.sementesReveladas = 0;
    // protocolo 2
    this.protocolo = null; // a primeira linha `protocolo`: dela em diante valem as regras novas
    this.inicioDoProtocolo = null;
    this.segredoDesde = null; // a primeira linha `protocolo` de versão 3: dela em diante todo pedido é v2
    this.chaves = [];
    this.verificadorPublicado = null;
    this.pedidos = [];
    this.pedidosPorSeq = new Map();
    this.idsDePedido = new Map();
    this.estornos = []; // todas as linhas `estorno`, para a lista pública
    this.sementes = new Map(); // SHA-256 -> semente, de toda semente revelada: serve ao modo resgate
    this.estornoDeCima = null; // o estorno da linha anterior, à espera do `par_perdido`
    this.ancoras = [];
    this.ancorasPorSeq = new Map();
    this.diasDeAncora = new Map();
    this.ultimaAncora = null; // a última válida: é ela que diz até onde o registro está coberto
  }

  /** `linha` é o contexto da linha (ou null, para erro do registro como um todo). */
  anotar(linha, regra, mensagem) {
    const erro = { seq: linha?.seq ?? null, regra, mensagem };
    this.erros.push({ erro, posicao: linha?.posicao ?? -1 });
    linha?.problemas.push(erro);
  }

  avisar(linha, regra, mensagem) {
    this.avisos.push({ seq: linha.seq, regra, mensagem });
  }

  jogador(id) {
    let j = this.jogadores.get(id);
    if (!j) {
      j = { id, pares: new Map(), clientSeeds: new Map(), ultimoCompromisso: 0, saldo: 0n, abertos: new Set(), idempotencia: new Map(),
        compromissosDePedido: new Map() };
      this.jogadores.set(id, j);
    }
    return j;
  }

  par(jogador, numero) {
    let p = jogador.pares.get(numero);
    if (!p) {
      // `linhas` guarda os contextos das linhas de semente do par: problema nelas contamina as aberturas
      p = { numero, linhas: [], compromisso: null, ativacao: null, revelacao: null, chave: null, sementeBate: null,
        compromissoAntes: false, proximoNonce: 0, usos: 0, quantas: 0, ultimoUso: null, perdido: null, estornos: [], quantosEstornos: 0,
        abertos: new Set(), retidoEm: null, soltoEm: null };
      jogador.pares.set(numero, p);
    }
    return p;
  }

  // --- leitura em ordem -----------------------------------------------------

  lerLinha(bruta, pre, posicao) {
    if (!ehObjeto(bruta)) {
      this.anotar({ seq: null, posicao, problemas: [] }, "formato", `a ${posicao + 1}ª linha do registro não é um objeto`);
      this.anterior = { seq: this.anterior ? somar1(this.anterior.seq) : 1, hash: null, tempo: this.anterior?.tempo ?? null };
      return;
    }
    const linha = {
      seq: inteiroPositivo(bruta.seq) ? bruta.seq : null,
      posicao, problemas: [], pre, dados: bruta.dados, tipo: bruta.tipo,
      criado_em: bruta.criado_em, tempo: instante(bruta.criado_em),
    };
    this.conferirCorrente(bruta, linha);
    if (!this.conferirFormato(bruta, linha)) return;
    switch (bruta.tipo) {
      case "precos_do_dia": if (dia(linha.dados.data)) this.diasDePreco.add(linha.dados.data); break;
      case "publicacao_tabela": this.lerTabela(linha); break;
      case "compromisso_semente": this.lerCompromisso(linha); break;
      case "ativacao_semente": this.lerAtivacao(linha); break;
      case "abertura": this.lerAbertura(linha); break;
      case "revelacao_semente": this.lerRevelacao(linha); break;
      case "recompra": this.lerRecompra(linha); break;
      case "credito_teste":
      case "ajuste": this.movimentar(linha, linha.dados.valor_centavos, 1n); break;
      case "protocolo": this.lerProtocolo(linha); break;
      case "verificador_publicado": {
        const [arquivo, sha256, bytes] = ["arquivo", "sha256", "bytes"].map((campo) => simples(linha.dados[campo]));
        this.verificadorPublicado = { seq: linha.seq, criadoEm: simples(linha.criado_em), arquivo, sha256, bytes };
        break;
      }
      case "pedido": this.lerPedido(linha); break;
      case "estorno": this.lerEstorno(linha); break;
      case "revelacao_pedido": this.lerSegredo(linha); break;
      case "pedido_recusado": this.lerRecusa(linha); break;
      case "par_perdido": this.lerPerda(linha); break;
      case "conferencia_tabela": this.lerConferencia(linha); break;
      case "ancora_diaria": this.lerAncoraDiaria(linha); break;
      case "ancora_confirmada": this.lerConfirmacao(linha); break;
    }
  }

  /** Regra 1, hash da linha e tempo. Depois de um erro, segue a partir da própria linha: um defeito, um erro. */
  conferirCorrente(bruta, linha) {
    const antes = this.anterior;
    const primeira = linha.posicao === 0;
    if (linha.seq === null) this.anotar(linha, "1", `seq inválido na ${linha.posicao + 1}ª linha`);
    else {
      const esperado = primeira ? 1 : somar1(antes.seq);
      if (esperado !== null && linha.seq !== esperado) this.anotar(linha, "1", `esperava a linha ${esperado} e veio a ${linha.seq}`);
      if (!this.hashes.has(linha.seq)) {
        this.hashes.set(linha.seq, linha.pre.hash ?? null);
        this.tempos.set(linha.seq, linha.tempo);
      }
    }
    if (!hash64(bruta.hash_anterior)) this.anotar(linha, "1", "hash_anterior não é um SHA-256 em hex minúsculo");
    else if (primeira) {
      if (bruta.hash_anterior !== HASH_ZERO) this.anotar(linha, "1", "a primeira linha precisa ter hash_anterior com 64 zeros");
    } else if (antes.hash !== null && bruta.hash_anterior !== antes.hash) {
      this.anotar(linha, "1", "corrente quebrada: hash_anterior não é o hash da linha de cima");
    }
    if (linha.pre.falhaNoHash) this.anotar(linha, "hash", `não dá para calcular o hash da linha: ${linha.pre.falhaNoHash}`);
    else if (bruta.hash !== linha.pre.hash) this.anotar(linha, "hash", "o conteúdo não bate com o hash da linha: ela foi alterada depois de gravada");

    if (linha.tempo === null) this.anotar(linha, "formato", "criado_em não é uma data UTC com segundos");
    else if (antes?.tempo != null && linha.tempo < antes.tempo) this.anotar(linha, "tempo", "criado_em é anterior ao da linha de cima");

    this.anterior = {
      seq: linha.seq ?? (primeira ? 1 : somar1(antes.seq)),
      hash: hash64(bruta.hash) ? bruta.hash : null,
      tempo: linha.tempo ?? antes?.tempo ?? null,
    };
  }

  /** Confere os campos. Só devolve false quando não há como interpretar o evento. */
  conferirFormato(bruta, linha) {
    const sobras = [];
    camposSobrando(bruta, CAMPOS_DA_LINHA, "", sobras);
    for (const s of sobras) this.anotar(linha, "formato", `${s} (não é coberto pelo hash)`);

    // Antes da linha `protocolo` valem só os eventos antigos.
    const novo = this.protocolo !== null || bruta.tipo === "protocolo";
    const comSegredo = bruta.tipo === "protocolo" ? bruta.dados?.versao === 3 : this.segredoDesde !== null;
    const campos = comSegredo ? CAMPOS_V3 : novo ? CAMPOS_V2 : CAMPOS;
    if (typeof bruta.tipo !== "string" || !Object.hasOwn(campos, bruta.tipo)) {
      this.anotar(linha, "formato", "tipo de evento desconhecido");
      return false;
    }
    if (!ehObjeto(bruta.dados)) {
      this.anotar(linha, "formato", "dados não é um objeto");
      // A abertura ilegível continua contando como abertura que não confere, e o protocolo ilegível liga as regras novas.
      if (bruta.tipo !== "abertura" && bruta.tipo !== "protocolo") return false;
      linha.dados = {};
      return true;
    }
    const obrigatorios = campos[bruta.tipo];
    const opcionais = (comSegredo ? CAMPOS_OPCIONAIS_V3 : novo ? CAMPOS_OPCIONAIS_V2 : CAMPOS_OPCIONAIS)[bruta.tipo] ?? {};
    for (const [campo, valido] of Object.entries(obrigatorios)) {
      if (!Object.hasOwn(bruta.dados, campo)) this.anotar(linha, "formato", `falta o campo ${campo}`);
      else if (!valido(bruta.dados[campo])) this.anotar(linha, "formato", `valor inválido no campo ${campo}`);
    }
    for (const [campo, valido] of Object.entries(opcionais)) {
      if (Object.hasOwn(bruta.dados, campo) && !valido(bruta.dados[campo])) this.anotar(linha, "formato", `valor inválido no campo ${campo}`);
    }
    const estranhos = [];
    camposSobrando(bruta.dados, [...Object.keys(obrigatorios), ...Object.keys(opcionais)], "dados.", estranhos);
    for (const e of estranhos) this.avisar(linha, "formato", e);
    return true;
  }

  // --- protocolo ----------------------------------------------------------------

  lerProtocolo(linha) {
    const d = linha.dados;
    const valores = d.versao === 3 ? VALORES_DA_VERSAO_3 : VALORES_DO_PROTOCOLO;
    const errados = Object.entries(valores).filter(([campo, valor]) => d[campo] !== valor).map(([campo]) => campo);
    if (errados.includes("versao")) this.anotar(linha, "protocolo", `versão ${mostrar(d.versao)} do protocolo: este verificador só conhece a 2 e a 3`);
    else if (errados.length) this.anotar(linha, "protocolo", `valores diferentes dos combinados no protocolo ${d.versao}: ${errados.join(", ")}`);
    if (d.versao === 3) this.segredoDesde ??= linha;
    else if (this.segredoDesde && d.versao === 2) {
      this.anotar(linha, "protocolo", `volta para a versão 2 depois da versão 3 (linha ${this.segredoDesde.seq}): o segredo do pedido não pode deixar de valer`);
    }
    if (hash64(d.chave_publica)) this.chaves.push({ seq: linha.seq, chave: d.chave_publica });
    if (this.protocolo) return;
    this.protocolo = linha;
    this.inicioDoProtocolo = this.anterior.tempo;
  }

  // --- tabelas (regra 5) ------------------------------------------------------

  lerTabela(linha) {
    this.contagemTabelas++;
    const d = linha.dados;
    const pronta = linha.pre.tabela;
    for (const p of pronta.problemas) this.anotar(linha, "5", p);
    const integra = linha.pre.hashTabela !== null && linha.pre.hashTabela === d.tabela_hash;
    if (!integra) this.anotar(linha, "5", "o SHA-256 da tabela não é o tabela_hash publicado");
    if (ehObjeto(d.tabela) && (d.tabela.pacote_id !== d.pacote_id || d.tabela.versao !== d.versao)) {
      this.anotar(linha, "5", "pacote ou versão da publicação não são os da tabela");
    }
    if (!textoCheio(d.pacote_id)) return;

    let pacote = this.pacotes.get(d.pacote_id);
    const primeiraDoPacote = !pacote;
    if (!pacote) {
      pacote = { ultimaVersao: 0, tabelas: [], ultimaConferencia: null };
      this.pacotes.set(d.pacote_id, pacote);
    }
    if (inteiroPositivo(d.versao)) {
      if (d.versao !== pacote.ultimaVersao + 1) {
        this.anotar(linha, "5", `esperava a versão ${pacote.ultimaVersao + 1} do pacote e veio a ${d.versao}`);
      }
      pacote.ultimaVersao = d.versao;
    }

    const valeDesde = instante(d.vale_desde);
    if (d.inaugural === true) {
      if (!primeiraDoPacote || d.versao !== 1) this.anotar(linha, "5", "só a versão 1, primeira do pacote, pode ser inaugural");
      if (this.compromissos.size > 0) this.anotar(linha, "5", "tabela inaugural publicada depois de já existir compromisso de semente");
      if (valeDesde !== null && linha.tempo !== null && valeDesde > linha.tempo) {
        this.anotar(linha, "5", "a inaugural vale na hora, mas vale_desde está no futuro");
      }
    } else if (valeDesde !== null) {
      if (d.vale_desde.slice(11) !== "15:00:00Z") this.anotar(linha, "5", "vale_desde não é meio-dia de São Paulo (15:00Z)");
      if (linha.tempo !== null && valeDesde - linha.tempo < ANTECEDENCIA_TABELA_MS) {
        this.anotar(linha, "5", "a tabela foi publicada menos de 5h30 antes de valer");
      }
    }
    if (pacote.tabelas.some((t) => t.valeDesde !== null && t.valeDesde === valeDesde)) {
      this.avisar(linha, "5", "duas versões do pacote começam a valer no mesmo instante; uso a de maior versão");
    }
    this.avisarPreco(linha);
    // Depois que o percentual de recompra passou a ser publicado, ele não pode sumir (regra 15).
    if (this.protocolo && !Object.hasOwn(d, "recompra_bps") && pacote.tabelas.some((t) => t.publicouRecompra)) {
      this.anotar(linha, "15", "a versão nova não publica recompra_bps, que uma versão anterior deste pacote já publicava");
    }

    const tabela = {
      linha, pronta, integra, valeDesde, pacote_id: d.pacote_id, versao: d.versao, hash: d.tabela_hash,
      conferencia: null,
      publicouRecompra: Object.hasOwn(d, "recompra_bps"),
      recompraBps: percentualBps(d.recompra_bps) ? d.recompra_bps : null,
      podeValer: this.protocolo === null || d.inaugural === true, // as outras esperam a conferência (regra 14)
    };
    pacote.tabelas.push(tabela);
    if (hash64(d.tabela_hash) && !this.tabelasPorHash.has(d.tabela_hash)) this.tabelasPorHash.set(d.tabela_hash, tabela);
  }

  tabelaEmVigor(pacoteId, tempo) {
    let melhor = null;
    for (const t of this.pacotes.get(pacoteId)?.tabelas ?? []) {
      if (!t.podeValer || t.valeDesde === null || t.valeDesde > tempo) continue;
      if (!melhor || t.valeDesde > melhor.valeDesde || (t.valeDesde === melhor.valeDesde && t.versao > melhor.versao)) melhor = t;
    }
    return melhor;
  }

  avisarPreco(linha) {
    const de = linha.dados.precos_de;
    if (!textoCheio(de) || this.diasDePreco.has(de) || this.precosAvisados.has(de)) return;
    this.precosAvisados.add(de);
    this.avisar(linha, "formato", `usa os preços de ${de}, que não têm linha precos_do_dia antes`);
  }

  // --- freio de preço (regra 14) --------------------------------------------------

  lerConferencia(linha) {
    const d = linha.dados;
    const pacote = this.pacotes.get(d.pacote_id);
    if (pacote) pacote.ultimaConferencia = linha; // para a regra 10 vale qualquer decisão, até a que freou
    const tabela = pacote?.tabelas.find((t) => t.versao === d.versao);
    if (!tabela) return this.anotar(linha, "14", "confere uma tabela que não foi publicada antes");
    if (tabela.conferencia) {
      return this.anotar(linha, "14", `a versão ${tabela.versao} já tinha sido conferida na linha ${tabela.conferencia.seq}`);
    }
    tabela.conferencia = linha;
    if (this.protocolo.posicao > tabela.linha.posicao) this.avisar(linha, "14", "a tabela é de antes do protocolo: ela vale sem conferência, diga o que disser esta linha");
    const hashCerto = d.tabela_hash === tabela.hash;
    if (!hashCerto) this.anotar(linha, "14", "o tabela_hash conferido não é o publicado");

    const falta = tabela.valeDesde === null || linha.tempo === null ? null : tabela.valeDesde - linha.tempo;
    const naJanela = falta !== null && falta > 0 && falta <= JANELA_CONFERENCIA_MS;
    if (!naJanela) {
      const mensagem = "conferência fora dos 60 minutos antes de a tabela valer";
      if (d.resultado === "entra") this.anotar(linha, "14", `${mensagem}: ela não deixa a tabela entrar`);
      else this.avisar(linha, "14", mensagem);
    }
    if (d.resultado === "entra" && naJanela && hashCerto) tabela.podeValer = true;
    this.conferirFreio(linha, tabela);
  }

  /** Refaz a conta do EV e a decisão. */
  conferirFreio(linha, tabela) {
    const d = linha.dados;
    const { problemas, valorPorCarta } = tabela.pronta;
    if (problemas.length > 0 || !ehObjeto(d.precos) || !Array.isArray(d.sem_leitura)) return; // já é erro na tabela ou no formato
    const alvoCerto = evBps(tabela.linha.dados.tabela, valorPorCarta);
    if (alvoCerto === null) return this.anotar(linha, "14", "não existe EV de um pacote com preço zero");
    let alvo = alvoCerto;
    if (inteiro(d.ev_alvo_bps)) {
      const diferenca = BigInt(d.ev_alvo_bps) - alvoCerto;
      if (diferenca >= -1n && diferenca <= 1n) alvo = BigInt(d.ev_alvo_bps);
      else this.anotar(linha, "14", `ev_alvo_bps diz ${d.ev_alvo_bps}, mas o EV da tabela é ${alvoCerto}`);
    }

    const cartasLidas = Object.keys(d.precos);
    if (d.motivo === "sem_leitura") {
      const limpo = d.resultado === "freada" && d.ev_bps === null && d.ptax === null && cartasLidas.length === 0 && d.sem_leitura.length === 0;
      if (!limpo) this.anotar(linha, "14", "sem leitura de preços, a tabela tem de ser freada, com ev_bps e ptax nulos e as listas vazias");
      return this.avisar(linha, "14", `a versão ${tabela.versao} foi freada sem leitura de preços: a casa deixou de medir`);
    }
    if (d.ptax === null) this.anotar(linha, "14", "falta a cotação (ptax) usada na conferência");
    const completas = cartasLidas.length === valorPorCarta.size && cartasLidas.every((c) => valorPorCarta.has(c));
    if (!completas) this.anotar(linha, "14", "precos não tem exatamente as cartas da tabela");
    const semLeitura = new Set(d.sem_leitura);
    if (semLeitura.size !== d.sem_leitura.length) this.anotar(linha, "14", "sem_leitura repete carta");
    for (const carta of semLeitura) {
      if (!valorPorCarta.has(carta)) this.anotar(linha, "14", `sem_leitura cita ${carta}, que não está na tabela`);
      else if (d.precos[carta] !== valorPorCarta.get(carta)) this.anotar(linha, "14", `${carta} está sem leitura, mas o preço dela não é o da tabela`);
    }
    if (semLeitura.size * 5 > valorPorCarta.size) {
      this.anotar(linha, "14", 'mais de um quinto das cartas ficou sem leitura: o motivo tinha de ser "sem_leitura"');
    }
    if (!completas) return;
    if (!Object.values(d.precos).every(inteiroNaoNegativo)) return this.anotar(linha, "14", "precos tem valor que não é inteiro em centavos");

    const ev = evBps(tabela.linha.dados.tabela, new Map(Object.entries(d.precos)));
    if (d.ev_bps !== Number(ev)) this.anotar(linha, "14", `ev_bps diz ${mostrar(d.ev_bps)}, mas a conta dá ${ev}`);
    const desvio = ev > alvo ? ev - alvo : alvo - ev;
    const dentro = desvio <= BigInt(VALORES_DO_PROTOCOLO.freio_bps);
    const [resultado, motivo] = dentro ? ["entra", "dentro_do_limite"] : ["freada", "ev_fora_do_limite"];
    if (d.resultado !== resultado || d.motivo !== motivo) {
      this.anotar(linha, "14", dentro
        ? `freada indevida: o EV está a ${desvio} pontos do alvo, dentro do limite, e a tabela tinha de entrar`
        : `a tabela tinha de ser freada: o EV está a ${desvio} pontos do alvo, fora do limite`);
    }
  }

  // --- âncoras diárias (regra 12) ---------------------------------------------------

  lerAncoraDiaria(linha) {
    const d = linha.dados;
    const { prova } = linha.pre;
    const anotar = (mensagem) => this.anotar(linha, "12", mensagem);
    const ancora = { linha, dia: d.dia, ateSeq: d.ate_seq, ateHash: d.ate_hash, valida: false, confirmacao: null, tentativas: 0 };
    this.ancoras.push(ancora);
    if (linha.seq !== null && !this.ancorasPorSeq.has(linha.seq)) this.ancorasPorSeq.set(linha.seq, ancora);

    if (dia(d.dia)) {
      if (this.diasDeAncora.has(d.dia)) anotar(`o dia ${d.dia} já tinha âncora na linha ${this.diasDeAncora.get(d.dia)}`);
      else this.diasDeAncora.set(d.dia, linha.seq);
    }
    if (inteiroPositivo(d.ate_seq)) {
      if (linha.seq !== null && d.ate_seq >= linha.seq) anotar("a âncora cobre uma linha que ainda não existia");
      else if (hash64(d.ate_hash) && this.hashes.get(d.ate_seq) !== d.ate_hash) {
        anotar(`ate_hash não é o hash da linha ${d.ate_seq}: o que foi carimbado não é este registro`);
      }
      if (this.ultimaAncora && d.ate_seq < this.ultimaAncora.ateSeq) anotar(`a âncora volta atrás: a anterior já ia até a linha ${this.ultimaAncora.ateSeq}`);
    }
    if (prova.problema) anotar(`a prova não é um arquivo .ots legível: ${prova.problema}`);
    else {
      if (prova.resumo !== d.ate_hash) anotar("a prova carimba outro hash, não o ate_hash");
      if (!prova.atestados.some((a) => a.mensagem !== null && (a.tipo === "pendente" || a.tipo === "bitcoin"))) {
        anotar("a prova não chega a nenhum atestado, nem pendente nem do Bitcoin");
      }
    }
    ancora.valida = !linha.problemas.some(herdavel);
    if (ancora.valida) this.ultimaAncora = ancora;
  }

  lerConfirmacao(linha) {
    const d = linha.dados;
    const { prova, bloco } = linha.pre;
    const anotar = (mensagem) => this.anotar(linha, "12", mensagem);
    const ancora = this.ancorasPorSeq.get(d.ancora_seq);
    if (!ancora) anotar("confirma uma âncora que não existe antes desta linha");
    else if (ancora.dia !== d.dia) anotar(`a âncora da linha ${d.ancora_seq} é do dia ${mostrar(ancora.dia)}, não do dia ${mostrar(d.dia)}`);

    if (prova.problema) anotar(`a prova não é um arquivo .ots legível: ${prova.problema}`);
    else {
      if (ancora && prova.resumo !== ancora.ateHash) anotar("a prova carimba outro hash, não o da âncora");
      const daAltura = prova.atestados.filter((a) => a.tipo === "bitcoin" && a.altura === d.altura && a.mensagem !== null);
      if (daAltura.length === 0) anotar(`a prova não chega a um atestado do Bitcoin no bloco ${mostrar(d.altura)}`);
      else if (bloco && !daAltura.some((a) => a.mensagem === bloco.raiz)) anotar("o resumo da prova não é a raiz de Merkle do bloco");
    }
    if (bloco) {
      if (bloco.alvo === null || bloco.hash > bloco.alvo) anotar("o cabeçalho não prova trabalho: o hash dele não atinge o alvo que ele mesmo declara");
      else if (bloco.hash >= 1n << BigInt(256 - this.trabalhoMinimoBits)) anotar("o bloco tem trabalho de menos para ser do Bitcoin de hoje");
      const carimbada = ancora?.linha.tempo ?? null;
      if (passou(bloco.tempo, carimbada, BLOCO_ANTES_MS)) anotar("o bloco é mais de 2 horas anterior à âncora que ele confirma");
      if (passou(carimbada, bloco.tempo, BLOCO_DEPOIS_MS)) {
        anotar("o bloco é de mais de 7 dias depois da âncora: carimbo tardio, sinal de passado reescrito");
      }
    }
    if (!ancora) return;
    ancora.tentativas++;
    if (!linha.problemas.some(herdavel)) ancora.confirmacao ??= { altura: d.altura, tempo: bloco.tempo };
  }

  /** Nenhum pedido enquanto houver linha sem âncora há mais de 30 horas. */
  conferirCobertura(linha) {
    const desde = this.ultimaAncora ? this.tempos.get(this.ultimaAncora.ateSeq + 1) ?? null : this.inicioDoProtocolo;
    if (!passou(desde, linha.tempo, MAX_SEM_ANCORA_MS)) return;
    const descoberta = this.ultimaAncora ? this.ultimaAncora.ateSeq + 1 : this.protocolo.seq;
    this.anotar(linha, "12", `pedido aceito com a linha ${descoberta} sem âncora há mais de ${VALORES_DO_PROTOCOLO.ancora_max_h} horas`);
  }

  // --- sementes (regras 2, 3 e 4) ----------------------------------------------

  parDaLinha(linha) {
    const { jogador, par } = linha.dados;
    if (!textoCheio(jogador) || !inteiroPositivo(par)) return null;
    const j = this.jogador(jogador);
    return { j, p: this.par(j, par) };
  }

  lerCompromisso(linha) {
    const hash = linha.dados.server_seed_hash;
    if (hash64(hash)) {
      if (this.compromissos.has(hash)) {
        this.anotar(linha, "2", `esta semente já foi comprometida na linha ${this.compromissos.get(hash)}: semente repetida é previsível`);
      } else this.compromissos.set(hash, linha.seq);
    }
    const alvo = this.parDaLinha(linha);
    if (!alvo) return;
    const { j, p } = alvo;
    p.linhas.push(linha);
    if (p.compromisso) {
      this.anotar(linha, "2", `o par ${p.numero} já tinha compromisso (linha ${p.compromisso.seq}): a casa poderia escolher entre os dois`);
      p.compromissoAntes = false;
      return;
    }
    p.compromisso = linha;
    if (p.ativacao) this.anotar(linha, "2", "compromisso publicado depois da ativação do par");
    if (p.numero !== j.ultimoCompromisso + 1) {
      this.anotar(linha, "3", `esperava o compromisso do par ${j.ultimoCompromisso + 1} e veio o do par ${p.numero}`);
    }
    j.ultimoCompromisso = p.numero;
  }

  lerAtivacao(linha) {
    const alvo = this.parDaLinha(linha);
    if (!alvo) return;
    const { j, p } = alvo;
    p.linhas.push(linha);
    if (p.ativacao) {
      this.anotar(linha, "3", `o par ${p.numero} já tinha sido ativado na linha ${p.ativacao.seq}`);
      return;
    }
    p.ativacao = linha;
    p.ultimoUso = linha.tempo;
    if (!p.compromisso) this.anotar(linha, "2", "par ativado sem compromisso publicado antes");
    else if (p.compromisso.dados.server_seed_hash !== linha.dados.server_seed_hash) {
      this.anotar(linha, "2", "a ativação cita uma semente diferente da comprometida");
    } else p.compromissoAntes = p.linhas.length === 2;
    // A semente deste par já nasceu com a casa conhecendo as client_seeds anteriores do jogador.
    const clientSeed = linha.dados.client_seed;
    if (j.clientSeeds.has(clientSeed)) {
      this.anotar(linha, "2", `client_seed repetida pelo jogador (já usada na linha ${j.clientSeeds.get(clientSeed)}): a casa já a conhecia ao escolher a semente deste par`);
    } else if (texto(clientSeed)) j.clientSeeds.set(clientSeed, linha.seq);
    const anterior = j.pares.get(p.numero - 1);
    if (p.numero > 1 && !anterior?.revelacao && !anterior?.perdido) {
      // Na versão 3, um pedido esquecido não prende a conta: o par dele fica retido e o jogador segue com outro.
      if (this.segredoDesde && anterior && esperandoSegredo(anterior)) anterior.retidoEm = linha;
      else this.anotar(linha, "3", `par ${p.numero} ativado antes da revelação do par ${p.numero - 1}${this.segredoDesde ? ", que não tinha pedido em aberto" : ""}`);
    }
  }

  /** Regra 13: a maior hora entre a ativação, os pedidos (na versão 3, também o desfecho deles) e o começo do protocolo. */
  ultimoUso(p) {
    if (p.ultimoUso === null || this.inicioDoProtocolo === null) return p.ultimoUso ?? this.inicioDoProtocolo;
    return Math.max(p.ultimoUso, this.inicioDoProtocolo);
  }

  /** Regra 13: o par passou da hora de ser revelado em `ate`? Com pedido v2 em aberto, o prazo não corre. */
  atrasado(p, ate) {
    if (esperandoSegredo(p)) return false;
    return p.retidoEm ? passou(p.soltoEm, ate, PRAZO_DESFECHO_MS) : passou(this.ultimoUso(p), ate, PRAZO_REVELACAO_MS);
  }

  lerRevelacao(linha) {
    const alvo = this.parDaLinha(linha);
    if (!alvo) return;
    const { j, p } = alvo;
    const d = linha.dados;
    const { hashSemente, chave } = linha.pre;
    p.linhas.push(linha);
    if (p.revelacao) this.anotar(linha, "3", `o par ${p.numero} já tinha sido revelado na linha ${p.revelacao.seq}`);
    if (!p.ativacao) this.anotar(linha, "3", "revelação de um par que não foi ativado");

    const prometido = p.compromisso?.dados.server_seed_hash;
    if (!p.compromisso) this.anotar(linha, "revelacao", "não há compromisso publicado para comparar com a semente revelada");
    else if (hashSemente && hashSemente !== prometido) {
      this.anotar(linha, "revelacao", "a semente revelada não é a do compromisso: SHA-256 diferente");
    }
    if (hashSemente && hashSemente !== d.server_seed_hash) this.anotar(linha, "revelacao", "server_seed_hash da revelação não é o SHA-256 da semente dela");
    if (p.ativacao && d.client_seed !== p.ativacao.dados.client_seed) this.anotar(linha, "revelacao", "a client_seed da revelação não é a da ativação");
    if (inteiroNaoNegativo(d.aberturas) && d.aberturas !== p.quantas) {
      this.anotar(linha, "4", `a revelação diz ${d.aberturas} aberturas, mas o registro mostra ${p.quantas}`);
    }
    for (const u of j.abertos) {
      if (u.par === p) this.anotar(linha, "11", `par revelado com o pedido da linha ${u.linha.seq} ainda em aberto`);
    }
    if (this.protocolo && !p.revelacao && !p.perdido && p.ativacao && this.atrasado(p, linha.tempo)) {
      this.avisar(linha, "13", `a semente do par ${p.numero} foi revelada com atraso`);
    }

    // Se só a linha do compromisso foi adulterada, a semente ainda bate com a ativação:
    // dá para refazer a conta (o par continua marcado com o problema).
    if (hashSemente) this.sementes.set(hashSemente, d.server_seed.toLowerCase());
    const serve = Boolean(hashSemente) && (hashSemente === prometido || hashSemente === p.ativacao?.dados.server_seed_hash);
    if (!p.revelacao || (serve && !p.chave)) {
      p.revelacao = linha;
      p.sementeBate = Boolean(hashSemente) && hashSemente === prometido;
      p.hashSemente = hashSemente ?? null;
      if (serve) p.chave = chave;
      if (p.sementeBate) this.sementesReveladas++;
    }
  }

  /** O outro fim de um par: a casa diz que não consegue mais ler a semente (regras 3, 11 e 13). */
  lerPerda(linha) {
    const alvo = this.parDaLinha(linha);
    if (!alvo) return;
    const { j, p } = alvo;
    const d = linha.dados;
    if (!p.ativacao) this.anotar(linha, "3", "declara perdido um par que não foi ativado");
    else {
      if (d.server_seed_hash !== p.ativacao.dados.server_seed_hash) this.anotar(linha, "4", "server_seed_hash diferente do par ativado");
      if (d.client_seed !== p.ativacao.dados.client_seed) this.anotar(linha, "4", "client_seed diferente da ativação");
    }
    if (inteiroNaoNegativo(d.aberturas) && d.aberturas !== p.quantas) {
      this.anotar(linha, "4", `o par perdido diz ${d.aberturas} aberturas, mas o registro mostra ${p.quantas}`);
    }
    for (const u of j.abertos) {
      if (u.par === p) this.anotar(linha, "11", `par declarado perdido com o pedido da linha ${u.linha.seq} ainda em aberto`);
    }
    const fim = p.perdido ?? p.revelacao;
    if (fim) return this.anotar(linha, "3", `o par ${p.numero} já tinha terminado na linha ${fim.seq}`);
    p.perdido = linha;
    if (p.usos === 0 && p.quantas === 0) return this.avisar(linha, "13", `a casa perdeu a semente do par ${p.numero}, que não teve nenhuma compra`);
    this.anotar(linha, "13", `a casa declarou perdida a semente do par ${p.numero}: ${quantas(p.quantas, "abertura", "aberturas")} e ${quantas(p.quantosEstornos, "estorno", "estornos")} sem prova para sempre`);
  }

  /** Revelou o que tinha declarado perdido: a casa tinha a semente. Um erro só, com as cartas que os estornos esconderam. */
  conferirPerdasDesmentidas() {
    for (const j of this.jogadores.values()) {
      for (const p of j.pares.values()) {
        if (!perdaDesmentida(p)) continue;
        const cartas = p.estornos.map(cartaQueSairia).join("");
        this.anotar(p.revelacao, "11", `a casa declarou perdida a semente do par ${p.numero} na linha ${p.perdido.seq}, mas tinha a semente${cartas}`);
      }
    }
  }

  // --- pedidos e estornos (regra 11) -------------------------------------------------

  lerPedido(linha) {
    const d = linha.dados;
    const u = { linha, comForcar: Object.hasOwn(d, "forcar"), jogador: null, par: null, tabela: null, emVigor: null,
      conferencia: null, desfecho: null, estado: "aberto", sorteio: null,
      formula: formulaDe(d), compromisso: null, compromissoCancelamento: null, segredo: null, revelacao: null, recusa: null };
    this.pedidos.push(u);
    if (linha.seq !== null && !this.pedidosPorSeq.has(linha.seq)) this.pedidosPorSeq.set(linha.seq, u);
    if (textoCheio(d.pedido)) {
      if (this.idsDePedido.has(d.pedido)) this.anotar(linha, "formato", `o id deste pedido já foi usado na linha ${this.idsDePedido.get(d.pedido)}`);
      else this.idsDePedido.set(d.pedido, linha.seq);
    }
    if (textoCheio(d.jogador)) {
      const j = this.jogador(d.jogador);
      u.jogador = j;
      const doPar = this.segredoDesde && this.parDaLinha(linha)?.p;
      for (const outro of j.abertos) {
        if (!this.segredoDesde) this.anotar(linha, "11", `o jogador já tinha o pedido da linha ${outro.linha.seq} em aberto`);
        else if (outro.par && outro.par === doPar) this.anotar(linha, "11", `o par ${doPar.numero} já tinha o pedido da linha ${outro.linha.seq} em aberto`);
      }
      j.abertos.add(u);
      if (textoCheio(d.chave_idempotencia)) {
        if (j.idempotencia.has(d.chave_idempotencia)) {
          this.anotar(linha, "11", `chave_idempotencia repetida pelo jogador (já usada na linha ${j.idempotencia.get(d.chave_idempotencia)})`);
        } else j.idempotencia.set(d.chave_idempotencia, linha.seq);
      }
    }

    this.conferirCompromissoDoPedido(linha, u);
    this.conferirParDoUso(linha, u, "pedido");
    const p = u.par;
    if (p?.ativacao) {
      if (p.retidoEm) this.anotar(linha, "3", `pedido novo no par ${p.numero}, que ficou retido quando o par seguinte foi ativado, na linha ${p.retidoEm.seq}`);
      else if (!p.perdido && this.atrasado(p, linha.tempo)) {
        this.anotar(linha, "13", `o par ${p.numero} estava parado há mais de 8 dias: a semente dele já devia ter sido revelada`);
      }
      if (linha.tempo !== null) p.ultimoUso = Math.max(p.ultimoUso ?? 0, linha.tempo);
    }
    p?.abertos.add(u);
    this.conferirCobertura(linha);
    u.conferencia = this.pacotes.get(d.pacote_id)?.ultimaConferencia ?? null;
    this.conferirTabelaDoUso(linha, u, "o pedido");
    this.movimentar(linha, d.preco_centavos, -1n);
  }

  /** Regra 16: o pedido leva o hash de um segredo que a casa ainda não tem. */
  conferirCompromissoDoPedido(linha, u) {
    const d = linha.dados;
    if (u.formula === "v1") {
      if (this.segredoDesde) this.anotar(linha, "16", "pedido do sorteio antigo (v1) depois de o segredo do pedido passar a valer: a casa já sabia a carta ao aceitar");
      return;
    }
    if (!this.segredoDesde) this.anotar(linha, "16", "pedido v2 antes da linha protocolo de versão 3");
    u.compromisso = this.lerCompromissoDoPedido(linha, u, "compromisso_pedido");
    u.compromissoCancelamento = this.lerCompromissoDoPedido(linha, u, "compromisso_cancelamento");
  }

  /** Os dois compromissos dividem a mesma lista: segredo já usado num papel não serve no outro, porque a casa pode conhecê-lo. */
  lerCompromissoDoPedido(linha, u, campo) {
    const valor = linha.dados[campo];
    if (!hash64(valor)) {
      this.anotar(linha, "16", `pedido v2 sem um ${campo} válido`);
      return null;
    }
    const usados = u.jogador?.compromissosDePedido;
    if (usados?.get(valor) === linha) this.anotar(linha, "16", "compromisso_cancelamento igual ao compromisso_pedido: entregar o segredo daria à casa a chave de cancelar");
    else if (usados?.has(valor)) this.anotar(linha, "16", `${campo} repetido pelo jogador (já usado na linha ${usados.get(valor).seq}): a casa já podia conhecer o segredo`);
    else usados?.set(valor, linha);
    return valor;
  }

  /** O segredo de uma linha é o que o pedido prometeu? Se for, passa a valer para refazer a conta. */
  casarSegredo(linha, u) {
    if (!u.compromisso) return false; // já é erro no pedido
    if (linha.pre.hashSegredo !== u.compromisso) {
      this.anotar(linha, "16", `o segredo_pedido não é o que o pedido da linha ${u.linha.seq} prometeu: SHA-256 diferente`);
      return false;
    }
    u.segredo = linha.dados.segredo_pedido.toLowerCase();
    return true;
  }

  /** `revelacao_pedido`: o segredo chegou e a carta não pôde sair na hora. */
  lerSegredo(linha) {
    const u = this.pedidoCitado(linha, "16");
    if (!u) return;
    if (linha.dados.jogador !== u.linha.dados.jogador) this.anotar(linha, "16", "segredo entregue em nome de outro jogador, não o do pedido");
    if (u.formula === "v1") return this.anotar(linha, "16", "segredo para um pedido v1, que não tem compromisso_pedido");
    if (u.revelacao) return this.anotar(linha, "16", `o segredo deste pedido já tinha sido entregue na linha ${u.revelacao.seq}`);
    if (u.desfecho) this.anotar(linha, "16", `o segredo aparece depois do desfecho do pedido, na linha ${u.desfecho.linha.seq}`);
    else u.revelacao = linha;
    if (semente(linha.dados.segredo_pedido)) this.casarSegredo(linha, u);
    this.conferirResgateDaLinha(linha, u);
  }

  /** Segredo que veio pela página de resgate: a linha diz a via e a hora que o aparelho declarou. */
  conferirResgateDaLinha(linha, u) {
    const d = linha.dados;
    const [temVia, temHora] = [Object.hasOwn(d, "via"), Object.hasOwn(d, "primeiro_envio_em")];
    if (temVia !== temHora) this.anotar(linha, "16", temVia ? "resgate sem o campo primeiro_envio_em" : 'primeiro_envio_em sem dizer via: "resgate"');
    const envio = instante(d.primeiro_envio_em);
    if (envio === null) return;
    if (u.linha.tempo !== null && envio < u.linha.tempo) this.anotar(linha, "16", "primeiro_envio_em é anterior ao pedido");
    if (linha.tempo !== null && envio > linha.tempo) this.anotar(linha, "16", "primeiro_envio_em é posterior à própria linha");
  }

  /** `pedido_recusado`: a mesma chave de idempotência com outro compromisso. Só informa; não mexe em nada. */
  lerRecusa(linha) {
    const d = linha.dados;
    const u = this.pedidoCitado(linha, "16");
    if (!u) return;
    const original = u.linha.dados;
    if (d.jogador !== original.jogador) this.anotar(linha, "16", "recusa em nome de outro jogador, não o do pedido");
    if (d.chave_idempotencia !== original.chave_idempotencia) this.anotar(linha, "16", "a chave_idempotencia da recusa não é a do pedido citado");
    if (d.compromisso_pedido === original.compromisso_pedido) this.anotar(linha, "16", "recusa com o mesmo compromisso_pedido do original: era só repetir a resposta");
    if (u.recusa) this.anotar(linha, "16", `este pedido já tinha uma recusa registrada na linha ${u.recusa.seq}`);
    else u.recusa = linha;
  }

  /** O pedido que a linha cita, se existir antes dela. */
  pedidoCitado(linha, regra = "11") {
    const d = linha.dados;
    const u = this.pedidosPorSeq.get(d.pedido_seq);
    if (u && u.linha.dados.pedido === d.pedido) return u;
    this.anotar(linha, regra, "o pedido citado não existe antes desta linha");
    return null;
  }

  /** Um pedido, um desfecho. Devolve false se ele já tinha um. */
  darDesfecho(u, tipo, linha) {
    if (u.desfecho) {
      this.anotar(linha, "11", `o pedido da linha ${u.linha.seq} já tinha desfecho na linha ${u.desfecho.linha.seq}`);
      return false;
    }
    u.desfecho = { tipo, linha };
    u.estado = tipo;
    u.jogador?.abertos.delete(u);
    const p = u.par;
    p?.abertos.delete(u);
    if (p && this.segredoDesde && linha.tempo !== null) {
      p.ultimoUso = Math.max(p.ultimoUso ?? 0, linha.tempo);
      p.soltoEm = linha.tempo;
    }
    return true;
  }

  lerEstorno(linha) {
    const d = linha.dados;
    this.estornos.push(linha);
    const u = this.pedidoCitado(linha);
    // Só a semente ilegível encerra o par: depois de um cancelamento, ele segue em uso.
    const ilegivel = !this.segredoDesde || d.motivo === "semente_ilegivel";
    if (u) {
      const original = u.linha.dados;
      if (d.jogador !== original.jogador) this.anotar(linha, "11", "estorno para outro jogador, não o do pedido");
      if (d.valor_centavos !== original.preco_centavos) {
        this.anotar(linha, "11", `estornou ${mostrar(d.valor_centavos)} centavos, mas o pedido custou ${mostrar(original.preco_centavos)}`);
      }
      if (this.darDesfecho(u, "estorno", linha)) {
        const culpas = this.segredoDesde ? this.culpasDoEstorno(linha, u) : [];
        Object.assign(u.desfecho, { culpas, ilegivel, cancelado: !ilegivel && culpas.length === 0 });
        if (u.par && !u.desfecho.cancelado) u.par.quantosEstornos++;
        if (ilegivel) u.par?.estornos.push(u);
      }
    }
    if (ilegivel && !u?.par?.perdido) this.estornoDeCima = { linha, jogador: u ? u.linha.dados.jogador : d.jogador, par: u?.par?.numero };
    this.movimentar(linha, d.valor_centavos, 1n);
  }

  /** Regra 17: por que este estorno não é um que o jogador pediu. Vazio = legítimo (ou semente ilegível, julgada nas regras 11 e 13). */
  culpasDoEstorno(linha, u) {
    const { motivo, segredo_cancelamento: dada } = linha.dados;
    if (motivo === "semente_ilegivel") return dada === undefined ? [] : ["a linha culpa a semente, mas traz uma chave de cancelamento"];
    if (motivo !== "cancelado_pelo_jogador") return [`o motivo ${JSON.stringify(mostrar(motivo))} não existe`];
    if (u.formula === "v1") return ["o pedido é do sorteio antigo, que não tem chave de cancelamento: a casa já sabia a carta"];
    const culpas = [];
    if (!semente(dada)) culpas.push("falta a chave de cancelamento, que só o jogador tem");
    else if (linha.pre.hashCancelamento !== u.compromissoCancelamento) culpas.push("a chave de cancelamento não é a que o pedido prometeu");
    if (u.revelacao) culpas.push(`o segredo do pedido já estava na linha ${u.revelacao.seq}, e a casa já sabia a carta`);
    if (u.par?.revelacao) culpas.push(`a semente do par já tinha sido revelada na linha ${u.par.revelacao.seq}`);
    return culpas;
  }

  /** A linha logo depois do estorno tem de ser o `par_perdido` do mesmo par. Sem linha seguinte, ainda não é erro. */
  conferirEstornoDeCima(seguinte) {
    const estorno = this.estornoDeCima;
    if (!estorno) return;
    this.estornoDeCima = null;
    const d = ehObjeto(seguinte) && seguinte.tipo === "par_perdido" && ehObjeto(seguinte.dados) ? seguinte.dados : null;
    if (d && d.jogador === estorno.jogador && (estorno.par === undefined || d.par === estorno.par)) return;
    this.anotar(estorno.linha, "11", "estorno sem o par_perdido do mesmo par na linha seguinte: a semente que não serviu para este pedido não podia continuar em uso");
  }

  // --- aberturas (regras 4, 6, 7, 10 e 11) -------------------------------------------

  lerAbertura(linha) {
    const d = linha.dados;
    const forcada = d.forcada === true;
    // `pedido` fica undefined nas aberturas do protocolo antigo e null nas novas que não têm um
    const a = { linha, forcada, pedido: undefined, pedidoAntes: false, conferencia: null, par: null, tabela: null, emVigor: null, sorteio: null,
      cartaRegistrada: forcada ? d.carta_sorteada : d.carta,
      formula: this.protocolo ? formulaDe(d) : "v1", segredo: null, segredoBate: false };
    this.aberturas.push(a);
    if (linha.seq !== null && !this.aberturasPorSeq.has(linha.seq)) this.aberturasPorSeq.set(linha.seq, a);
    if (textoCheio(d.abertura)) {
      if (this.idsDeAbertura.has(d.abertura)) this.anotar(linha, "formato", `o id desta abertura já foi usado na linha ${this.idsDeAbertura.get(d.abertura)}`);
      else this.idsDeAbertura.set(d.abertura, linha.seq);
    }

    if (forcada && !Object.hasOwn(d, "carta_sorteada")) this.anotar(linha, "7", "abertura forçada sem carta_sorteada");
    if (!forcada && Object.hasOwn(d, "carta_sorteada")) this.anotar(linha, "7", "tem carta_sorteada, mas não está marcada como forçada");

    if (this.protocolo) a.pedido = this.casarComPedido(linha, a);
    this.conferirSegredoDaAbertura(linha, a);
    if (a.pedido) {
      // O par, a tabela e o dinheiro já foram conferidos no pedido, que é o que vale.
      const u = a.pedido;
      a.par = u.par;
      a.tabela = u.tabela;
      a.emVigor = u.emVigor;
      a.conferencia = u.conferencia;
      if (a.par) {
        a.par.quantas++;
        this.conferirNaoTerminado(linha, a.par, "abertura");
      }
    } else {
      this.conferirParDoUso(linha, a, "abertura");
      if (a.par) a.par.quantas++;
      this.conferirTabelaDoUso(linha, a, "a abertura");
    }
    this.conferirCartaDaAbertura(linha, a.tabela ?? a.emVigor);
    if (!a.pedido) this.movimentar(linha, d.preco_centavos, -1n);
  }

  /** Regra 16: a fórmula é a do pedido, e o segredo é o que ele prometeu. */
  conferirSegredoDaAbertura(linha, a) {
    const u = a.pedido;
    if (u) {
      if (a.formula !== u.formula) this.anotar(linha, "16", `a abertura se diz ${a.formula}, mas o pedido da linha ${u.linha.seq} é ${u.formula}`);
      a.formula = u.formula;
    }
    if (a.formula === "v1") return;
    const dela = linha.dados.segredo_pedido;
    if (!semente(dela)) this.anotar(linha, "16", "abertura v2 sem um segredo_pedido válido");
    else if (u) a.segredoBate = this.casarSegredo(linha, u);
    a.segredo = u ? u.segredo : semente(dela) ? dela.toLowerCase() : null;
  }

  casarComPedido(linha, a) {
    const d = linha.dados;
    if (!textoCheio(d.pedido) || !inteiroPositivo(d.pedido_seq)) {
      this.anotar(linha, "11", "abertura sem pedido registrado antes");
      return null;
    }
    const u = this.pedidoCitado(linha);
    if (!u) return null;
    const diferentes = REPETIDOS_DO_PEDIDO.filter((campo) => d[campo] !== u.linha.dados[campo]);
    if (diferentes.length) this.anotar(linha, "11", `a abertura não repete o pedido da linha ${u.linha.seq}: ${diferentes.join(", ")}`);
    const marcaBate = a.forcada === u.comForcar;
    if (!marcaBate) {
      this.anotar(linha, "11", a.forcada ? "abertura forçada, mas o pedido não era de demonstração" : "o pedido era de demonstração, mas a abertura não diz que foi forçada");
    }
    const primeira = this.darDesfecho(u, "abertura", linha);
    if (primeira) u.desfecho.cartaRegistrada = a.cartaRegistrada;
    a.pedidoAntes = primeira && diferentes.length === 0 && marcaBate;
    return u;
  }

  conferirNaoTerminado(linha, p, oque) {
    if (p.perdido) this.anotar(linha, "3", `${oque} depois de o par ${p.numero} ser declarado perdido na linha ${p.perdido.seq}`);
    else if (p.revelacao) this.anotar(linha, "4", `${oque} depois da revelação do par ${p.numero}: a semente já era pública`);
  }

  /** `uso` é o que gasta um nonce do par: a abertura do protocolo antigo ou o pedido. */
  conferirParDoUso(linha, uso, oque) {
    const alvo = this.parDaLinha(linha);
    if (!alvo) return;
    const { p } = alvo;
    const d = linha.dados;
    uso.par = p;
    if (!p.ativacao) this.anotar(linha, "4", `${oque} antes da ativação do par ${p.numero}`);
    else {
      if (d.server_seed_hash !== p.ativacao.dados.server_seed_hash) this.anotar(linha, "4", "server_seed_hash diferente do par ativado");
      if (d.client_seed !== p.ativacao.dados.client_seed) this.anotar(linha, "4", "client_seed diferente da ativação");
    }
    this.conferirNaoTerminado(linha, p, oque);
    if (uso.pedido === null) return; // abertura nova sem pedido: já é erro, e quem conta os nonces são os pedidos
    p.usos++;
    if (inteiroNaoNegativo(d.nonce)) {
      if (d.nonce > p.proximoNonce) this.anotar(linha, "4", `nonce pulado: esperava ${p.proximoNonce} e veio ${d.nonce} (resultado escondido)`);
      else if (d.nonce < p.proximoNonce) this.anotar(linha, "4", `nonce repetido ou fora de ordem: esperava ${p.proximoNonce} e veio ${d.nonce}`);
      p.proximoNonce = Math.max(p.proximoNonce, d.nonce + 1);
    } else p.proximoNonce++;
    if (p.usos > MAX_ABERTURAS_POR_PAR || (inteiro(d.nonce) && d.nonce >= MAX_ABERTURAS_POR_PAR)) {
      this.anotar(linha, "4", `o par passou de ${MAX_ABERTURAS_POR_PAR} aberturas`);
    }
  }

  conferirTabelaDoUso(linha, uso, oque) {
    const d = linha.dados;
    const citada = this.tabelasPorHash.get(d.tabela_hash);
    if (citada && citada.pacote_id === d.pacote_id) uso.tabela = citada;
    else this.anotar(linha, "6", `a tabela citada não foi publicada antes ${oque === "o pedido" ? "deste pedido" : "desta abertura"}`);

    if (linha.tempo !== null && textoCheio(d.pacote_id)) {
      uso.emVigor = this.tabelaEmVigor(d.pacote_id, linha.tempo);
      if (!uso.emVigor) this.anotar(linha, "6", "não havia tabela em vigor para este pacote");
      else if (uso.tabela && uso.tabela !== uso.emVigor) {
        const semFreio = uso.tabela.podeValer ? "" : ", porque ela não passou na conferência de preço";
        this.anotar(linha, "6", `usou a versão ${uso.tabela.versao}, mas a que valia era a ${uso.emVigor.versao} (linha ${uso.emVigor.linha.seq})${semFreio}`);
      }
    }
    const ativacao = uso.par?.ativacao;
    if (uso.tabela && ativacao && ativacao.posicao < uso.tabela.linha.posicao) {
      this.anotar(linha, "10", `o par foi ativado na linha ${ativacao.seq}, antes da publicação da tabela (linha ${uso.tabela.linha.seq}): a casa poderia ter escolhido a tabela conhecendo a semente`);
    } else if (uso.conferencia && ativacao && ativacao.posicao < uso.conferencia.posicao) {
      this.anotar(linha, "10", `o par foi ativado na linha ${ativacao.seq}, antes da última conferência de tabela (linha ${uso.conferencia.seq}): a casa poderia ter decidido qual tabela vale conhecendo a semente`);
    }
    const tabela = uso.tabela ?? uso.emVigor;
    if (!tabela) return;
    if (d.versao !== tabela.versao) this.anotar(linha, "6", `${oque} diz versão ${mostrar(d.versao)}, mas a tabela é a versão ${mostrar(tabela.versao)}`);
    const { preco } = tabela.pronta;
    if (preco !== undefined && d.preco_centavos !== preco) this.anotar(linha, "6", "preco_centavos não é o da tabela");
  }

  conferirCartaDaAbertura(linha, tabela) {
    if (!tabela) return;
    const d = linha.dados;
    const { valorPorCarta } = tabela.pronta;
    if (!valorPorCarta.has(d.carta)) this.anotar(linha, "6", "a carta não existe na tabela");
    else if (d.valor_centavos !== valorPorCarta.get(d.carta)) this.anotar(linha, "6", "valor_centavos não é o da tabela");
  }

  /** Refaz a conta de uma abertura. No protocolo 2, com os dados do pedido: foi ele que fixou o sorteio. */
  async recalcular(a) {
    const { linha, tabela } = a;
    a.sorteio = await refazerSorteio(a, (a.pedido?.linha ?? linha).dados, a.segredo);
    if (!a.sorteio || a.sorteio.carta === a.cartaRegistrada) return;
    const mensagem = `a conta dá ${a.sorteio.carta}, mas o registro diz ${mostrar(a.cartaRegistrada)}`;
    // Tabela adulterada já é erro na linha dela; as cartas que mudam por causa disso são consequência.
    if (tabela.integra) this.anotar(linha, a.forcada ? "7" : "sorteio", mensagem);
    else linha.problemas.push({ seq: linha.seq, regra: "sorteio", mensagem });
  }

  /** Pedido que não virou abertura: que carta o jogador deixou de receber. */
  async recalcularPedido(u) {
    u.sorteio = await refazerSorteio(u, u.linha.dados, u.segredo);
    if (u.desfecho?.tipo !== "estorno") return;
    const { linha, culpas, ilegivel } = u.desfecho;
    if (culpas.length > 0) this.anotar(linha, "17", `a casa trocou a carta por dinheiro: ${culpas.join("; ")}${cartaQueSairia(u)}`);
    else if (ilegivel && u.par?.revelacao && !perdaDesmentida(u.par)) {
      this.anotar(linha, "11", `estorno indevido: a semente do par foi revelada na linha ${u.par.revelacao.seq}, então a casa podia fazer o sorteio${cartaQueSairia(u)}`);
    }
  }

  // --- dinheiro (regras 8, 9 e 15) ------------------------------------------------

  lerRecompra(linha) {
    const d = linha.dados;
    const a = this.aberturasPorSeq.get(d.abertura_seq);
    if (!a) this.anotar(linha, "8", "recompra de uma abertura que não existe antes desta linha");
    else {
      const original = a.linha.dados;
      if (original.abertura !== d.abertura) this.anotar(linha, "8", "o id da abertura não é o da linha citada");
      if (original.jogador !== d.jogador) this.anotar(linha, "8", "recompra feita por outro jogador");
      if (original.carta !== d.carta) this.anotar(linha, "8", "a carta recomprada não é a da abertura");
      if (a.recompra) this.anotar(linha, "8", `a abertura já tinha sido vendida de volta na linha ${a.recompra.seq}`);
      else a.recompra = linha;
    }
    if (inteiroNaoNegativo(d.valor_centavos) && inteiroNaoNegativo(d.percentual_bps) && inteiroNaoNegativo(d.pago_centavos)) {
      const devido = (BigInt(d.valor_centavos) * BigInt(d.percentual_bps)) / 10000n;
      if (BigInt(d.pago_centavos) !== devido) this.anotar(linha, "8", `pagou ${d.pago_centavos} centavos, mas a conta dá ${devido}`);
    }
    if (this.protocolo && d.arredondamento !== "para_baixo") this.anotar(linha, "15", 'a recompra tem de dizer arredondamento: "para_baixo"');
    if (this.protocolo && a) this.conferirPercentual(linha, a.linha.dados.pacote_id);
    this.avisarPreco(linha);
    this.movimentar(linha, d.pago_centavos, 1n);
  }

  /** O percentual é o da tabela em vigor na hora da recompra, não na da compra. Tabela antiga, sem o campo, não tem como conferir. */
  conferirPercentual(linha, pacoteId) {
    const d = linha.dados;
    const tabela = linha.tempo === null ? null : this.tabelaEmVigor(pacoteId, linha.tempo);
    if (!tabela || tabela.recompraBps === null || !inteiroNaoNegativo(d.percentual_bps) || d.percentual_bps === tabela.recompraBps) return;
    this.anotar(linha, "15", `recompra a ${d.percentual_bps} pontos-base, mas a tabela em vigor (versão ${mostrar(tabela.versao)}, linha ${tabela.linha.seq}) publica ${tabela.recompraBps}`);
  }

  /** Acusa a linha em que o saldo passa a negativo; não repete enquanto ele não voltar. */
  movimentar(linha, centavos, sinal) {
    if (!textoCheio(linha.dados.jogador) || !Number.isSafeInteger(centavos)) return;
    const j = this.jogador(linha.dados.jogador);
    const antes = j.saldo;
    j.saldo += sinal * BigInt(centavos);
    if (antes >= 0n && j.saldo < 0n) this.anotar(linha, "9", `o saldo do jogador ficou negativo (${j.saldo} centavos)`);
  }

  // --- prazos, contra a hora de referência (regras 11, 12, 13 e 14) --------------------

  conferirPrazos(agora) {
    // A última linha já existe: um relógio atrasado não a põe no futuro.
    const ultima = this.anterior?.tempo ?? null;
    const ref = agora === null || ultima === null ? agora ?? ultima : Math.max(agora, ultima);
    this.referencia = ref;
    if (!this.protocolo) return;

    for (const u of this.pedidos) {
      // Sem o segredo no registro, não dá para saber se falta o jogador mandar ou a casa admitir: o pedido espera, à vista de todos.
      if (u.desfecho || (u.formula === "v2" && !u.revelacao)) continue;
      if (!passou((u.revelacao ?? u.linha).tempo, ref, PRAZO_DESFECHO_MS)) continue;
      u.estado = "sem_desfecho";
      this.anotar(u.linha, "11", (u.revelacao
        ? `pedido sem abertura nem estorno há mais de 15 minutos do segredo entregue na linha ${u.revelacao.seq}: a casa já sabia a carta e se calou`
        : "pedido sem abertura nem estorno há mais de 15 minutos: a casa aceitou a compra e se calou") + cartaQueSairia(u));
    }
    for (const j of this.jogadores.values()) {
      for (const p of j.pares.values()) {
        if (!p.ativacao || p.revelacao || p.perdido || !this.atrasado(p, ref)) continue;
        this.anotar(p.ativacao, "13", p.retidoEm
          ? `o pedido que prendia o par ${p.numero} terminou há mais de 15 minutos e a semente dele não foi revelada`
          : `o par ${p.numero} está parado há mais de 8 dias e a semente dele não foi revelada`);
      }
    }
    for (const a of this.ancoras) {
      if (!a.valida || a.confirmacao || !passou(a.linha.tempo, ref, PRAZO_CONFIRMACAO_MS)) continue;
      this.anotar(a.linha, "12", "âncora sem confirmação do Bitcoin há mais de 7 dias");
    }
    for (const { tabelas } of this.pacotes.values()) {
      for (const t of tabelas) {
        if (t.podeValer || t.conferencia || !passou(t.valeDesde, ref, -1)) continue;
        this.avisar(t.linha, "14", `a versão ${mostrar(t.versao)} não teve conferência de preço e não entrou em vigor`);
      }
    }
  }

  // --- conclusão -----------------------------------------------------------------

  async concluir(lista, ancoras, recibos) {
    const contagens = {
      aberturas: this.aberturas.length, recalculadas: 0, aguardando: 0, semProva: 0, forcadas: 0, impossiveis: 0,
      forcadasRecalculadas: 0, conferem: 0, naoConferem: 0,
      sementesReveladas: this.sementesReveladas, tabelas: this.contagemTabelas, jogadores: this.jogadores.size,
      pedidos: { total: this.pedidos.length, abertos: 0, estornados: 0, semDesfecho: 0 },
      aberturasPorSorteio: { v1: 0, v2: 0 },
      resgates: { total: 0, maiorEsperaS: null },
    };
    const aberturas = new Map();
    for (const a of this.aberturas) {
      const d = detalhar(a);
      contagens.aberturasPorSorteio[a.formula]++;
      if (semProva(a.par)) contagens.semProva++;
      else if (a.forcada) {
        contagens.forcadas++;
        if (a.sorteio) contagens.forcadasRecalculadas++;
      } else if (a.sorteio) contagens.recalculadas++;
      else if (a.par && !a.par.revelacao) contagens.aguardando++;
      else contagens.impossiveis++;
      if (d.estado === "confere") contagens.conferem++;
      if (d.estado === "nao_confere") contagens.naoConferem++;
      // seq repetido: fica à mostra a que não confere
      if (d.seq !== null && (!aberturas.has(d.seq) || d.estado === "nao_confere")) aberturas.set(d.seq, d);
    }
    const pedidos = new Map();
    const pedidosAbertos = [];
    for (const u of this.pedidos) {
      if (!u.desfecho) {
        pedidosAbertos.push({ pedidoSeq: u.linha.seq, jogador: simples(u.linha.dados.jogador), desde: simples(u.linha.criado_em),
          haS: segundosEntre(u.linha.tempo, this.referencia), segredoNoRegistro: u.formula === "v2" ? Boolean(u.revelacao) : null });
      }
      if (u.revelacao?.dados.via === "resgate") {
        contagens.resgates.total++;
        const espera = u.desfecho?.tipo === "abertura" ? segundosEntre(u.linha.tempo, u.desfecho.linha.tempo) : null;
        if (espera !== null) contagens.resgates.maiorEsperaS = Math.max(contagens.resgates.maiorEsperaS ?? 0, espera);
      }
      if (u.estado === "aberto") contagens.pedidos.abertos++;
      if (u.estado === "estorno") contagens.pedidos.estornados++;
      if (u.estado === "sem_desfecho") contagens.pedidos.semDesfecho++;
      if (u.linha.seq !== null && !pedidos.has(u.linha.seq)) pedidos.set(u.linha.seq, detalharPedido(u));
    }
    // Os dois avisos sobre o registro inteiro vão na frente, para o limite da lista nunca os cortar.
    const demonstracoes = this.aberturas.filter((a) => a.forcada);
    if (demonstracoes.length > 0) {
      const n = demonstracoes.length;
      this.avisos.unshift({ seq: demonstracoes[0].linha.seq, regra: "7", mensagem: n === 1
        ? "1 abertura é de demonstração: nela a carta foi escolhida, não sorteada. Ela só vale como demonstração"
        : `${n} aberturas são de demonstração: nelas a carta foi escolhida, não sorteada. Elas só valem como demonstração` });
    }
    if (!this.protocolo && lista.length > 0) {
      this.avisos.unshift({ seq: null, regra: "protocolo", mensagem: "registro do protocolo antigo: sem pedidos antes do sorteio, sem recibos e sem âncora diária" });
    }

    const ultima = lista.at(-1);
    const resultado = {
      ok: false,
      linhas: lista.length,
      cabeca: {
        seq: ehObjeto(ultima) && inteiroPositivo(ultima.seq) ? ultima.seq : null,
        hash: ehObjeto(ultima) && hash64(ultima.hash) ? ultima.hash : null,
      },
      protocoloDesde: this.protocolo?.seq ?? null,
      segredoDesde: this.segredoDesde?.seq ?? null,
      referencia: emTexto(this.referencia),
      chaves: this.chaves,
      verificadorPublicado: this.verificadorPublicado,
      contagens,
      erros: [],
      totalErros: 0,
      avisos: [],
      totalAvisos: 0,
      ancoras: [],
      ancorasDiarias: this.ancoras.map(detalharAncora),
      recibos: [],
      devidas: [],
      pedidosAbertos,
      cancelamentos: this.estornos.map(({ seq, dados: d }) => ({
        pedidoSeq: simples(d.pedido_seq), estornoSeq: seq, jogador: simples(d.jogador), valorCentavos: simples(d.valor_centavos), motivo: simples(d.motivo) })),
      aberturas,
      pedidos,
      hashes: this.hashes,
    };
    porDentroDe.set(resultado, { pedidos: this.pedidosPorSeq, sementes: this.sementes, referencia: this.referencia });
    const deFora = (seq, regra, mensagem) => this.erros.push({ erro: { seq, regra, mensagem }, posicao: -1 });
    for (const ancora of ancoras) {
      const c = conferirAncora(resultado, ancora);
      resultado.ancoras.push(c);
      if (!c.confere) deFora(c.seq, "ancora", c.mensagem);
    }
    for (const recibo of recibos) {
      const c = await conferirRecibo(resultado, recibo);
      resultado.recibos.push(c);
      if (c.devida) {
        if (!resultado.devidas.some((x) => x.pedidoSeq === c.seq)) resultado.devidas.push(c.devida);
      } else if (c.confere === false) deFora(c.seq, "recibo", c.mensagem);
      if (c.confere === null) this.avisos.push({ seq: c.seq, regra: "recibo", mensagem: c.mensagem });
    }
    this.erros.sort((x, y) => x.posicao - y.posicao); // estável: âncoras e recibos primeiro, depois a ordem do registro
    resultado.totalErros = this.erros.length;
    resultado.erros = this.erros.slice(0, LIMITE_DE_ERROS).map((e) => e.erro);
    resultado.totalAvisos = this.avisos.length;
    resultado.avisos = this.avisos.slice(0, LIMITE_DE_ERROS);
    resultado.ok = resultado.totalErros === 0 && resultado.devidas.length === 0;
    return resultado;
  }
}

function somar1(n) {
  return n === null || n === undefined ? null : n + 1;
}

function mostrar(v) {
  return typeof v === "string" || typeof v === "number" ? String(v) : "(inválido)";
}

/** Valor do registro para mostrar: quem desenha não pode tropeçar num objeto no lugar de um texto. */
function simples(v) {
  return v !== null && typeof v === "object" ? "(inválido)" : v ?? null;
}

/** O instante como no registro, ou null (também para o que não cabe numa data). */
function emTexto(ms) {
  const data = new Date(ms ?? NaN);
  return Number.isNaN(data.getTime()) ? null : data.toISOString().replace(/\.\d{3}Z$/, "Z");
}

/** piso(soma(peso x valor) x 10000 / (soma(peso) x preço)), em inteiros. Null se o preço for zero. */
function evBps(tabela, valores) {
  let soma = 0n;
  let pesos = 0n;
  for (const { card_id, peso } of tabela.linhas) {
    soma += BigInt(peso) * BigInt(valores.get(card_id));
    pesos += BigInt(peso);
  }
  return tabela.preco_centavos === 0 ? null : (soma * 10000n) / (pesos * BigInt(tabela.preco_centavos));
}

const quantas = (n, um, varios) => `${n} ${n === 1 ? um : varios}`;

/** Segundos inteiros entre dois instantes, ou null se faltar um deles. Relógio para trás conta zero. */
const segundosEntre = (de, ate) => (de == null || ate == null ? null : Math.max(0, Math.floor((ate - de) / 1000)));

/** O par tem pedido v2 em aberto, com ou sem o segredo no registro. */
const esperandoSegredo = (p) => [...p.abertos].some((u) => u.formula === "v2");
const semProva = (p) => Boolean(p?.perdido) && !p.revelacao;
const perdaDesmentida = (p) => Boolean(p.perdido && p.revelacao) && p.revelacao.posicao > p.perdido.posicao;

/** O sorteio de um pedido (ou de uma abertura antiga), ou null se falta semente, tabela ou segredo para isso. */
async function refazerSorteio({ par, tabela, formula }, dados, segredo) {
  if (!par?.chave || !tabela?.pronta.sorteavel || !texto(dados.client_seed) || !inteiroNaoNegativo(dados.nonce)) return null;
  if (formula === "v2" && !segredo) return null;
  const { client_seed, nonce, pacote_id, tabela_hash } = dados;
  return sortear(par.chave, tabela.pronta, { client_seed, nonce, pacote_id, tabela_hash, protocolo: formula, segredo_pedido: segredo });
}

function cartaQueSairia({ sorteio, tabela, formula, segredo, par }) {
  if (!sorteio) return formula === "v2" && !segredo && par?.chave ? ". A carta só dá para saber com o segredo do pedido, que está com o jogador" : "";
  return `. Teria saído a carta ${sorteio.carta}, de ${mostrar(tabela.pronta.valorPorCarta.get(sorteio.carta))} centavos`;
}

/** Continuidade fala da vizinhança da linha, e a regra 15, só da recompra: não contaminam as aberturas. */
const herdavel = (problema) => !["1", "tempo", "15"].includes(problema.regra);

const herdados = (linhas) => linhas.slice(0, 20).flatMap((l) => l.problemas.filter(herdavel).slice(0, 5));

function detalharPedido(u) {
  const d = u.linha.dados;
  return {
    seq: u.linha.seq,
    estado: u.estado, // "aberto", "sem_desfecho", "abertura" ou "estorno"
    id: simples(d.pedido),
    criadoEm: simples(u.linha.criado_em),
    jogador: simples(d.jogador),
    precoCentavos: simples(d.preco_centavos),
    desfechoSeq: u.desfecho?.linha.seq ?? null,
    protocolo: u.formula,
    revelacaoSeq: u.revelacao?.seq ?? null, // a linha `revelacao_pedido`, se houve
    cancelado: Boolean(u.desfecho?.cancelado), // estorno com a chave que só quem comprou tinha
    motivoDoEstorno: u.desfecho?.tipo === "estorno" ? simples(u.desfecho.linha.dados.motivo) : null,
    cartaQueSairia: u.sorteio?.carta ?? null, // só de pedido que não virou abertura, com o par já revelado
  };
}

function detalharAncora(a) {
  let estado = "pendente";
  if (!a.valida) estado = "invalida";
  else if (a.confirmacao) estado = "confirmada";
  else if (a.tentativas > 0) estado = "invalida"; // disseram que confirmou, e a prova não presta
  const confirmada = estado === "confirmada" ? a.confirmacao : null;
  return {
    dia: simples(a.dia), seq: a.linha.seq, ateSeq: simples(a.ateSeq), estado,
    altura: confirmada?.altura ?? null, blocoEm: emTexto(confirmada?.tempo),
  };
}

function detalhar(a) {
  const { linha, par, tabela, sorteio, forcada, pedido, conferencia } = a;
  const d = linha.dados;
  const problemas = [
    ...linha.problemas,
    ...herdados(pedido ? [pedido.linha] : []),
    ...herdados(par?.linhas ?? []),
    ...herdados(tabela ? [tabela.linha] : []),
    ...herdados(tabela?.conferencia ? [tabela.conferencia] : []),
  ];
  const revelada = Boolean(par?.revelacao);
  const daPerda = herdados(par?.perdido ? [par.perdido] : []);
  let estado = "confere";
  // A perda em si (regra 13) não diz que a abertura está errada: diz que ela ficou sem prova.
  if (problemas.length > 0 || daPerda.some((p) => p.regra !== "13") || (revelada && !sorteio)) estado = "nao_confere";
  else if (semProva(par)) estado = "sem_prova";
  else if (forcada) estado = "forcada";
  else if (!revelada) estado = "aguardando";
  problemas.push(...daPerda);
  const antesDaSemente = (outra) => outra.posicao < par.ativacao.posicao;
  return {
    seq: linha.seq,
    estado,
    id: simples(d.abertura),
    criadoEm: simples(linha.criado_em),
    jogador: simples(d.jogador),
    par: simples(d.par),
    nonce: simples(d.nonce),
    pacote: simples(d.pacote_id),
    versao: simples(d.versao),
    tabelaHash: simples(d.tabela_hash),
    valorCentavos: simples(d.valor_centavos),
    precoCentavos: simples(d.preco_centavos),
    protocolo: a.formula, // a fórmula do sorteio: "v1" ou "v2"
    forcada,
    revelada,
    compromisso: simples(par?.compromisso?.dados.server_seed_hash),
    clientSeed: simples(d.client_seed),
    sementeRevelada: simples(par?.revelacao?.dados.server_seed),
    hashDaSemente: par?.hashSemente ?? null,
    mensagem: sorteio?.mensagem ?? null,
    hmac: sorteio?.hmac ?? null,
    contador: sorteio?.contador ?? null,
    bloco: sorteio?.bloco ?? null,
    r: sorteio?.r ?? null,
    limite: sorteio?.limite ?? null,
    indice: sorteio?.indice ?? null,
    total: sorteio?.total ?? null,
    cartaRecalculada: sorteio?.carta ?? null,
    cartaRegistrada: simples(a.cartaRegistrada), // nas forçadas, é a carta_sorteada
    cartaMostrada: simples(d.carta),
    seqCompromisso: simples(par?.compromisso?.seq),
    seqAtivacao: simples(par?.ativacao?.seq),
    seqRevelacao: simples(par?.revelacao?.seq),
    seqTabela: simples(tabela?.linha.seq),
    compromissoEm: simples(par?.compromisso?.criado_em),
    ativacaoEm: simples(par?.ativacao?.criado_em),
    revelacaoEm: simples(par?.revelacao?.criado_em),
    tabelaEm: simples(tabela?.linha.criado_em),
    tabelaValeDesde: simples(tabela?.linha.dados.vale_desde),
    // só nas de par declarado perdido
    ...(par?.perdido ? { seqPerda: par.perdido.seq, perdaEm: simples(par.perdido.criado_em) } : {}),
    // só nas aberturas do protocolo 2
    ...(pedido === undefined ? {} : {
      pedidoSeq: pedido?.linha.seq ?? null,
      pedidoEm: simples(pedido?.linha.criado_em),
      seqConferencia: conferencia?.seq ?? null,
    }),
    // só nas do sorteio v2
    ...(a.formula === "v1" ? {} : {
      compromissoPedido: pedido?.compromisso ?? null,
      segredoPedido: simples(d.segredo_pedido),
      seqRevelacaoPedido: pedido?.revelacao?.seq ?? null,
    }),
    // null = ainda não dá para saber
    etapas: {
      compromissoAntes: Boolean(par?.compromissoAntes) && d.server_seed_hash === par.compromisso.dados.server_seed_hash,
      sementeBate: revelada ? par.sementeBate : null,
      tabelaAntes: Boolean(tabela) && tabela === a.emVigor && !tabela.linha.problemas.some(herdavel),
      tabelaAntesDaSemente: Boolean(tabela && par?.ativacao) && antesDaSemente(tabela.linha) && (!conferencia || antesDaSemente(conferencia)),
      contaRefeita: revelada ? Boolean(sorteio) : null,
      cartaBate: sorteio ? sorteio.carta === a.cartaRegistrada : revelada ? false : null,
      ...(pedido === undefined ? {} : { pedidoAntes: a.pedidoAntes }),
      ...(a.formula === "v1" ? {} : { segredoBate: a.segredoBate }),
    },
    problemas,
  };
}
