#!/usr/bin/env node
// Verificador do registro pela linha de comando. Saída: 0 confere, 1 divergência, 2 erro de uso ou leitura.
import { readFile } from "node:fs/promises";
import { parseArgs } from "node:util";
import { conferirResgate, duracao, emReais, lerAncora, lerRecibo, lerRegistroEmTexto, lerSementes, separarRecibos, verificarRegistro } from "./nucleo.js";

const USO = `Uso: node verificar.mjs <arquivo .json/.jsonl ou URL base do servidor> [opções]
     node verificar.mjs --resgate arquivo.txt [--semente hex] [registro] [opções]

  --ancora seq:hash   compara a linha seq com um hash guardado fora do servidor (pode repetir)
  --recibo texto      confere um recibo seu, seq:hash:assinatura:chave (pode repetir)
  --recibos arquivo   confere vários: um compacto por linha, ou JSON
                      Com :segredo no fim do recibo, diz também a carta que sairia. Prefira o arquivo:
                      o que vai na linha de comando fica no histórico do terminal.
                      Se você cancelou a compra, o fim é :c e a chave de cancelamento.
  --resgate arquivo   refaz as compras de um texto de resgate. Funciona sem registro e sem rede. O texto tem os seus
                      segredos: guarde bem o arquivo
  --semente hex       semente da casa para o resgate, se o registro não a tiver (pode repetir)
  --abertura seq      mostra a conta de uma abertura
  --json              saída em JSON (sem o detalhe das aberturas, a não ser a pedida)

Os prazos são medidos contra a hora de agora, com URL, ou contra a hora da última linha, com arquivo.

Código de saída: 0 se tudo confere, 1 se há divergência, carta ou devolução devida, ou compra de resgate que não confere, 2 se erro de
uso ou leitura (ou se este ambiente não sabe conferir a assinatura de um recibo). No resgate, faltar só a semente é 0.`;

class ErroDeUso extends Error {}

function lerArgumentos() {
  let lidos;
  try {
    lidos = parseArgs({
      allowPositionals: true,
      options: {
        ancora: { type: "string", multiple: true, default: [] },
        recibo: { type: "string", multiple: true, default: [] },
        recibos: { type: "string" },
        resgate: { type: "string" },
        semente: { type: "string", multiple: true, default: [] },
        abertura: { type: "string" },
        json: { type: "boolean", default: false },
        ajuda: { type: "boolean", short: "h", default: false },
      },
    });
  } catch (e) {
    throw new ErroDeUso(e.message);
  }
  const { values, positionals } = lidos;
  if (values.ajuda) return { ajuda: true };
  if (positionals.length > 1 || (positionals.length === 0 && values.resgate === undefined)) throw new ErroDeUso("informe um arquivo ou uma URL");
  if (positionals.length === 0 && (values.ancora.length || values.recibo.length || values.recibos !== undefined || values.abertura !== undefined)) {
    throw new ErroDeUso("--ancora, --recibo, --recibos e --abertura precisam de um registro");
  }
  if (values.semente.length && values.resgate === undefined) throw new ErroDeUso("--semente só serve junto com --resgate");
  if (lerSementes(values.semente).ilegiveis) throw new ErroDeUso("--semente espera 64 caracteres em hex");
  const ancoras = values.ancora.map((a) => {
    const lida = lerAncora(a);
    if (!lida) throw new ErroDeUso(`âncora malformada: ${a} (o formato é seq:hash)`);
    return lida;
  });
  if (values.abertura !== undefined && !/^[1-9]\d{0,14}$/.test(values.abertura)) {
    throw new ErroDeUso("--abertura espera o número (seq) da linha");
  }
  const recibos = values.recibo.map((r, i) => legivel(r, `${i + 1}º --recibo`));
  return { origem: positionals[0], ancoras, recibos, resgate: values.resgate, sementes: values.semente, arquivoDeRecibos: values.recibos, abertura: values.abertura && Number(values.abertura), json: values.json };
}

/** Recibo ilegível é erro de uso: parar é melhor que dizer que o registro não confere. O texto dele não se repete: pode ter o segredo. */
function legivel(recibo, nome) {
  if (!lerRecibo(recibo)) throw new ErroDeUso(`recibo malformado: ${nome} (o formato é seq:hash:assinatura:chave, com ou sem :segredo ou :c<chave de cancelamento>, ou o JSON do recibo)`);
  return recibo;
}

async function baixar(base) {
  const linhas = [];
  let desde = 1;
  while (desde !== null) {
    const url = `${base.replace(/\/+$/, "")}/registro?desde=${desde}&limite=1000`;
    const resposta = await fetch(url, { signal: AbortSignal.timeout(60000) });
    if (!resposta.ok) throw new Error(`${url} respondeu ${resposta.status}`);
    const pagina = await resposta.json();
    if (!Array.isArray(pagina?.linhas)) throw new Error(`${url} não devolveu uma lista de linhas`);
    for (const l of pagina.linhas) linhas.push(l);
    const proximo = pagina.proximo ?? null;
    if (proximo !== null && !(Number.isSafeInteger(proximo) && proximo > desde)) throw new Error(`${url} devolveu "proximo" inválido`);
    desde = proximo;
  }
  return linhas;
}

const ESTADOS = {
  confere: "Confere",
  nao_confere: "Não confere",
  aguardando: "Aguardando revelação da semente",
  sem_prova: "Sem prova: a casa declarou perdida a semente, e ninguém mais pode conferir este sorteio",
  forcada: "Demonstração (carta escolhida, não sorteada)",
};

function escreverAbertura(seq, a) {
  if (!a) return console.log(`\nAbertura ${seq}: não existe abertura nessa linha do registro.`);
  const campos = [
    ["Compromisso", `${a.compromisso} (linha ${a.seqCompromisso})`],
    ["Ativação", `linha ${a.seqAtivacao}, client_seed ${a.clientSeed}`],
    ["Pedido", a.pedidoSeq ? `linha ${a.pedidoSeq}, antes do sorteio` : a.pedidoSeq === null ? "não há pedido antes desta abertura" : null],
    ["Sorteio", a.protocolo === "v2" ? `v2, com o segredo ${a.segredoPedido} (${a.etapas.segredoBate ? "é" : "NÃO É"} o que o pedido prometeu)` : "v1"],
    ["Tabela", `versão ${a.versao}, ${a.tabelaHash} (linha ${a.seqTabela})`],
    ["Semente", a.sementeRevelada ? `${a.sementeRevelada} (linha ${a.seqRevelacao})` : a.seqPerda ? `declarada perdida pela casa na linha ${a.seqPerda}` : "ainda não revelada"],
    ["Mensagem", a.mensagem],
    ["HMAC", a.hmac],
    ["r", a.r === null ? null : `${a.r} (bloco ${a.bloco + 1}, contador ${a.contador}, limite ${a.limite})`],
    ["Índice", a.indice === null ? null : `${a.indice} de ${a.total}`],
    ["Carta refeita", a.cartaRecalculada],
    ["Carta gravada", a.cartaRegistrada],
    ["Carta mostrada", a.forcada ? a.cartaMostrada : null],
  ];
  console.log(`\nAbertura ${seq}: ${ESTADOS[a.estado]}`);
  for (const [nome, valor] of campos) if (valor !== null) console.log(`  ${nome.padEnd(15)}${limpar(valor)}`);
  for (const p of a.problemas) console.log(`  Problema na linha ${p.seq} [${p.regra}]: ${limpar(p.mensagem)}`);
}

const FALA_DO_RECIBO = {
  confere: "confere", cancelado: "confere, cancelado", em_aberto: "confere, em aberto", nao_confere: "NÃO CONFERE", devida: "CARTA DEVIDA", devolucao_devida: "DEVOLUÇÃO DEVIDA", sem_conferir: "NÃO DEU PARA CONFERIR AQUI",
};

/** Texto do registro não pode mandar comandos para o terminal. */
const limpar = (t) => String(t).replace(/\p{C}/gu, "?");

const maisAntigo = (abertos) => abertos.reduce((pior, p) => (!pior || (p.haS ?? -1) > (pior.haS ?? -1) ? p : pior), null);
const NA_LISTA = 50;
const MOTIVOS = { cancelado_pelo_jogador: "cancelado por quem comprou", semente_ilegivel: "a casa disse que perdeu a semente" };
const SEGREDO = new Map([[true, "o segredo já está no registro"], [false, "sem o segredo no registro"]]);

/** Pedidos em aberto e estornos aparecem sempre, mesmo quando não há nenhum. */
function escreverListas(r) {
  const listar = (titulo, itens, falar) => {
    console.log(`\n${titulo}: ${itens.length || "nenhum"}`);
    for (const x of itens.slice(0, NA_LISTA)) console.log(`  ${limpar(falar(x))}`);
    if (itens.length > NA_LISTA) console.log(`  ... e mais ${itens.length - NA_LISTA} (todos com --json)`);
  };
  listar("Pedidos em aberto", r.pedidosAbertos, (p) => `linha ${p.pedidoSeq ?? "?"}, ${p.jogador}, desde ${p.desde}, há ${duracao(p.haS ?? NaN)}${SEGREDO.has(p.segredoNoRegistro) ? `, ${SEGREDO.get(p.segredoNoRegistro)}` : ""}`);
  listar("Cancelamentos e estornos", r.cancelamentos, (e) => {
    const irregular = r.pedidos.get(e.pedidoSeq)?.cancelado === false && e.motivo === "cancelado_pelo_jogador";
    return `linha ${e.estornoSeq ?? "?"}, ${e.jogador}, ${emReais(e.valorCentavos)}, pedido ${e.pedidoSeq ?? "?"}: ${irregular ? "a casa diz que foi cancelado por quem comprou, e NÃO CONFERE" : Object.hasOwn(MOTIVOS, e.motivo) ? MOTIVOS[e.motivo] : e.motivo}`;
  });
}

const FALA_DA_COMPRA = { carta: "CARTA", falta_semente: "falta a semente", invalido: "NÃO CONFERE", devolucao_devida: "DEVOLUÇÃO DEVIDA", devolvida: "devolvida" };

function escreverResgate({ compras, avisos }) {
  console.log(`Resgate: ${compras.length} compra(s) no texto.`);
  for (const a of avisos) console.log(`Atenção: ${a}.`);
  for (const c of compras) {
    console.log(`  Compra ${c.pedidoSeq === null ? "sem número" : `da linha ${c.pedidoSeq}`}: ${c.estado === "carta" && c.situacaoNoRegistro?.estado === "cancelado" ? "cancelada por quem comprou. A carta seria" : FALA_DA_COMPRA[c.estado]}${c.estado === "carta" ? ` ${limpar(c.carta)}, de ${emReais(c.valorCentavos)}` : ""}`);
    for (const m of c.motivos) console.log(`    ${limpar(m)}.`);
    const s = c.situacaoNoRegistro;
    if (s) console.log(`    No registro: ${FALA_DO_RECIBO[s.estado]}: ${limpar(s.mensagem)}.`);
  }
}

/** 1 se algo no resgate não confere ou a casa deve a carta; 2 se não deu para conferir a assinatura; senão, 0. */
function codigoDoResgate({ compras }) {
  if (compras.some((c) => c.estado === "invalido" || c.situacaoNoRegistro?.confere === false)) return 1;
  return compras.some((c) => !c.assinaturaConferida) ? 2 : 0;
}

function oQueDeve(devidas) {
  const devolucoes = devidas.filter((d) => d.devolucao);
  const cartas = devidas.length - devolucoes.length;
  const total = devolucoes.reduce((soma, d) => soma + d.precoCentavos, 0);
  return [cartas && `a carta de ${cartas} compra(s) sua(s)`, devolucoes.length && `devolver o preço de ${devolucoes.length} compra(s) sua(s), ${emReais(total)}`].filter(Boolean).join(" e ");
}

function escreverResumo(r, abertura) {
  const c = r.contagens;
  const devida = r.totalErros === 0 && r.devidas.length > 0;
  if (devida) console.log(`Devida: nenhuma divergência no registro, mas a casa ainda deve ${oQueDeve(r.devidas)}.`);
  else console.log(r.ok ? "Confere: nenhuma divergência no registro." : `Não confere: ${r.totalErros} divergência(s) no registro.`);
  for (const a of r.avisos.filter((x) => x.regra === "7")) console.log(`Atenção: ${a.mensagem}.`);
  console.log(`  Linhas          ${r.linhas}`);
  console.log(`  Cabeça          ${r.cabeca.seq}:${r.cabeca.hash}`);
  if (r.protocoloDesde === null) console.log("  Protocolo       antigo, sem pedidos, recibos nem âncora diária");
  else console.log(`  Protocolo       2, desde a linha ${r.protocoloDesde}${r.segredoDesde === null ? "" : `; 3, com segredo do pedido, desde a linha ${r.segredoDesde}`}`);
  console.log(`  Referência      ${r.referencia ?? "nenhuma"} (prazos medidos contra esta hora)`);
  console.log(`  Aberturas       ${c.aberturas} de ${c.jogadores} jogador(es)`);
  if (r.segredoDesde !== null) console.log(`    por sorteio   ${c.aberturasPorSorteio.v1} v1, ${c.aberturasPorSorteio.v2} v2 (com segredo do pedido)`);
  console.log(`    recalculadas  ${c.recalculadas}`);
  console.log(`    aguardando    ${c.aguardando}`);
  if (c.semProva) console.log(`    SEM PROVA     ${c.semProva} (a casa perdeu a semente: não dá mais para conferir)`);
  console.log(`    forçadas      ${c.forcadas} (${c.forcadasRecalculadas} já recalculadas)`);
  if (c.impossiveis) console.log(`    sem conta     ${c.impossiveis} (falta semente ou tabela válida)`);
  if (r.protocoloDesde !== null) {
    const p = c.pedidos;
    console.log(`  Pedidos         ${p.total}: ${p.abertos} em aberto, ${p.estornados} estornado(s), ${p.semDesfecho ? `${p.semDesfecho} SEM DESFECHO` : "nenhum sem desfecho"}`);
    const antigo = maisAntigo(r.pedidosAbertos);
    if (antigo) console.log(`    mais antigo   linha ${antigo.pedidoSeq ?? "?"}, em aberto há ${duracao(antigo.haS ?? NaN)}`);
    const g = c.resgates;
    console.log(`  Resgates        ${g.total}${g.maiorEsperaS === null ? "" : `, com espera de até ${duracao(g.maiorEsperaS)} pela carta. Muitos com espera longa são mau sinal`}`);
  }
  console.log(`  Sementes        ${c.sementesReveladas} revelada(s)`);
  console.log(`  Tabelas         ${c.tabelas}`);
  for (const a of r.ancoras) console.log(`  Âncora          ${a.confere ? "confere" : "NÃO CONFERE"}: ${a.mensagem}`);
  if (!r.ancoras.length) console.log("  Âncora          nenhuma informada: corte do fim ou reescrita completa não seriam percebidos");
  if (r.protocoloDesde !== null) {
    const quantas = (estado) => r.ancorasDiarias.filter((a) => a.estado === estado).length;
    console.log(`  Âncoras diárias ${r.ancorasDiarias.length}: ${quantas("confirmada")} confirmada(s) no Bitcoin, ${quantas("pendente")} pendente(s), ${quantas("invalida")} inválida(s)`);
    const ultima = r.ancorasDiarias.findLast((a) => a.estado === "confirmada");
    if (ultima) console.log(`                  linhas até a ${ultima.ateSeq} já existiam no bloco ${ultima.altura}, de ${ultima.blocoEm}`);
  }
  for (const x of r.recibos) console.log(`  Recibo          ${FALA_DO_RECIBO[x.estado]}: ${limpar(x.mensagem)}`);
  const v = r.verificadorPublicado;
  if (v) console.log(`  Verificador     ${limpar(v.arquivo)}, sha256 ${limpar(v.sha256)}, ${limpar(v.bytes)} bytes (linha ${v.seq})`);
  if (r.protocoloDesde !== null) escreverListas(r);
  if (r.totalErros) {
    console.log("\nDivergências [regra]:");
    for (const e of r.erros) console.log(`  linha ${e.seq ?? "?"} [${e.regra}] ${limpar(e.mensagem)}`);
    if (r.totalErros > r.erros.length) console.log(`  ... e mais ${r.totalErros - r.erros.length}`);
  }
  if (r.totalAvisos) {
    console.log("\nAvisos (não reprovam):");
    for (const a of r.avisos.slice(0, 20)) console.log(`  linha ${a.seq ?? "?"} ${limpar(a.mensagem)}`);
    if (r.totalAvisos > 20) console.log(`  ... e mais ${r.totalAvisos - 20}`);
  }
  if (abertura) escreverAbertura(abertura, r.aberturas.get(abertura));
}

try {
  const args = lerArgumentos();
  if (args.ajuda) console.log(USO);
  else {
    const recibos = [...args.recibos];
    if (args.arquivoDeRecibos !== undefined) {
      const lidos = separarRecibos(await readFile(args.arquivoDeRecibos, "utf8"));
      if (lidos.length === 0) throw new ErroDeUso("o arquivo de recibos está vazio");
      recibos.push(...lidos.map((r, i) => legivel(r, `${i + 1}º do arquivo`)));
    }
    let r = null;
    if (args.origem !== undefined) {
      const daRede = /^https?:\/\//i.test(args.origem);
      const linhas = daRede ? await baixar(args.origem) : lerRegistroEmTexto(await readFile(args.origem, "utf8"));
      r = await verificarRegistro(linhas, { ancoras: args.ancoras, recibos, agora: daRede ? Date.now() : undefined });
    }
    let resgate = null;
    if (args.resgate !== undefined) {
      resgate = await conferirResgate(await readFile(args.resgate, "utf8"), { registro: r, semente: args.sementes });
      if (resgate.problema) throw new ErroDeUso(`texto de resgate: ${resgate.problema}`);
    }
    if (args.json) {
      const { hashes, aberturas, pedidos, ...publico } = r ?? {};
      if (args.abertura) publico.abertura = aberturas.get(args.abertura) ?? null;
      if (resgate) publico.resgate = resgate;
      console.log(JSON.stringify(publico, null, 2));
    } else {
      if (resgate) escreverResgate(resgate);
      if (r && resgate) console.log("");
      if (r) escreverResumo(r, args.abertura);
    }
    const falta = args.abertura && !r.aberturas.has(args.abertura);
    const doRegistro = !r ? 0 : !r.ok || falta ? 1 : r.recibos.some((x) => x.confere === null) ? 2 : 0;
    const doResgate = resgate ? codigoDoResgate(resgate) : 0;
    process.exitCode = doRegistro === 1 || doResgate === 1 ? 1 : Math.max(doRegistro, doResgate);
  }
} catch (e) {
  console.error(e instanceof ErroDeUso ? `${e.message}\n\n${USO}` : `Erro de leitura: ${e.message}${e.cause?.message ? ` (${e.cause.message})` : ""}`);
  process.exitCode = 2;
}
