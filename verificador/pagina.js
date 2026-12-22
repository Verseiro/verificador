// Página do verificador: lê o registro (de um servidor ou de um arquivo), confere tudo no navegador e explica o resultado.
// Foi feita para rodar fora do domínio do jogo. Todo texto vindo do registro entra por textContent.
import { conferirAncora, conferirRecibo, conferirResgate, duracao, lerAncora, lerRecibo, lerRegistroEmTexto, separarRecibos, verificarRegistro } from "./nucleo.js";

const ABERTURAS_POR_VEZ = 20;
const ANCORAS_A_VISTA = 5;
const PENDENCIAS_A_VISTA = 5;
const $ = (id) => document.getElementById(id);

// Os parâmetros valem depois do ? ou depois do #. Recibo pode ter o segredo do pedido, e o que vem depois do ? vai para
// quem hospeda a página: por isso, daqui em diante, recibo só aparece depois do #.
const PARAMETROS = ["servidor", "abertura", "ancora", "recibo"];
let depoisDoJogoDaVelha = new Set(["recibo"]);
let busca = lerEndereco(); // os parâmetros que valem; em iframe o endereço de verdade pode não mudar
let origem = null; // { servidor } ou { arquivo (nome), conteudo (File) }
let leitura = 0; // cada leitura nova invalida a anterior
let linhas = null;
let resultado = null;
let ancoras = []; // coladas pela pessoa nesta visita; as do endereço são lidas a cada desenho
let recibosColados = [];
let recibos = []; // todos, já conferidos
let resgatePedido = null; // { conteudo, semente }: só na memória desta página, nunca no endereço
let aberturasAVista = ABERTURAS_POR_VEZ;

// --- endereço da página ------------------------------------------------------------

function lerEndereco() {
  const daBusca = new URLSearchParams(location.search);
  const doFragmento = new URLSearchParams(location.hash.slice(1));
  const valem = new URLSearchParams();
  depoisDoJogoDaVelha = new Set(["recibo", ...PARAMETROS.filter((nome) => doFragmento.has(nome))]);
  for (const nome of PARAMETROS) {
    const valores = [...doFragmento.getAll(nome), ...daBusca.getAll(nome)];
    // só há um servidor e uma abertura por vez: o que está depois do # manda
    for (const v of nome === "servidor" || nome === "abertura" ? valores.slice(0, 1) : valores) valem.append(nome, v);
  }
  return valem;
}

function montarEndereco(params) {
  const antes = new URLSearchParams();
  const depois = new URLSearchParams();
  for (const [nome, valor] of params) (depoisDoJogoDaVelha.has(nome) ? depois : antes).append(nome, valor);
  return `?${antes}${depois.toString() && `#${depois}`}`;
}

/** Recibo que chegou depois do ? sai dali: recarregar, copiar ou abrir em outra aba não o manda de novo a ninguém. */
function esconderRecibos() {
  if (!new URLSearchParams(location.search).has("recibo")) return;
  try {
    history.replaceState(null, "", montarEndereco(busca));
  } catch {
    // iframe que não deixa mexer no histórico
  }
}

// --- utilidades de tela ------------------------------------------------------

function el(tag, atributos = {}, ...filhos) {
  const no = document.createElement(tag);
  for (const [nome, valor] of Object.entries(atributos)) if (valor !== null) no.setAttribute(nome, valor);
  no.append(...filhos.filter((f) => f !== null).map((f) => (f instanceof Node ? f : document.createTextNode(String(f)))));
  return no;
}
const par = (nome, valor, codigo = false) => el("div", {}, el("dt", {}, nome), el("dd", {}, codigo ? el("code", {}, valor) : valor));
const paragrafo = (texto, classe = null) => el("p", { class: classe }, texto);

const numero = (n) => n.toLocaleString("pt-BR");
const quantos = (n, um, varios) => `${numero(n)} ${n === 1 ? um : varios}`;
const reais = (centavos) => (Number.isSafeInteger(centavos) ? (centavos / 100).toLocaleString("pt-BR", { style: "currency", currency: "BRL" }) : "valor inválido");
const relogio = new Intl.DateTimeFormat("pt-BR", { dateStyle: "short", timeStyle: "medium", timeZone: "America/Sao_Paulo" });
function quando(iso) {
  const ms = Date.parse(iso);
  return Number.isNaN(ms) ? "data inválida" : `${relogio.format(ms)} (Brasília)`;
}
const ha = (segundos) => `há ${duracao(segundos ?? NaN)}`;
const naLinha = (seq, iso) => `linha ${seq ?? "?"}, em ${quando(iso)}`;

function mostrarVeredito(estado, titulo, ...textos) {
  const caixa = $("veredito");
  caixa.dataset.estado = estado;
  caixa.setAttribute("aria-busy", String(estado === "carregando"));
  caixa.replaceChildren(el("strong", {}, titulo), ...textos.filter(Boolean).map((t) => paragrafo(t)));
}

function andamento(texto) {
  $("andamento").textContent = texto;
}

// --- de onde vem o registro ----------------------------------------------------------

/** Endereço base do servidor, ou null. Só https, ou http na própria máquina. */
function lerServidor(texto) {
  const t = texto.trim();
  let url;
  try {
    url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(t) ? t : `https://${t}`);
  } catch {
    return null;
  }
  const naMaquina = url.protocol === "http:" && ["localhost", "127.0.0.1"].includes(url.hostname);
  if ((url.protocol !== "https:" && !naMaquina) || url.username || url.password) return null;
  return (url.origin + url.pathname).replace(/\/+$/, "");
}

/** A página está no próprio jogo? Só se a mesma origem responder com uma cabeça de registro. */
async function servidorDaPropriaOrigem() {
  if (!/^https?:$/.test(location.protocol) || location.origin === "null") return null;
  try {
    const resposta = await fetch(`${location.origin}/registro/cabeca`, { cache: "no-store", referrerPolicy: "no-referrer", signal: AbortSignal.timeout?.(15000) });
    if (!resposta.ok) return null;
    const cabeca = await resposta.json();
    return Number.isSafeInteger(cabeca?.seq) && /^[0-9a-f]{64}$/.test(cabeca.hash) ? location.origin : null;
  } catch {
    return null;
  }
}

async function comecar() {
  const pedida = busca.get("servidor");
  if (pedida !== null && pedida.trim() !== "") {
    const servidor = lerServidor(pedida);
    if (servidor) return lerDe({ servidor });
    $("origem").open = true;
    return mostrarVeredito("falha", "Endereço inválido", "Nada foi conferido: o servidor no endereço desta página não serve.", "Use um endereço que comece com https://.");
  }
  const minha = ++leitura;
  const propria = await servidorDaPropriaOrigem();
  if (minha !== leitura) return; // a pessoa já escolheu outro enquanto isso
  if (propria) return lerDe({ servidor: propria });
  mostrarVeredito("sem_registro", "Escolha o registro", "Esta página ainda não sabe qual registro conferir.", "Informe o endereço do servidor do jogo ou abra um arquivo do registro.");
  $("origem").open = true;
}

function lerDe(nova) {
  origem = nova;
  ancoras = [];
  recibosColados = [];
  for (const id of ["retorno-ancora", "retorno-recibo", "retorno-servidor"]) $(id).textContent = "";
  $("origem").open = false;
  return conferirTudo();
}

async function lerArquivo(arquivo) {
  if (!arquivo) return;
  const params = new URLSearchParams(busca);
  params.delete("servidor");
  mudarEndereco(montarEndereco(params));
  await lerDe({ arquivo: arquivo.name, conteudo: arquivo });
}

// --- registro ------------------------------------------------------------------

async function baixarRegistro(servidor, aindaVale) {
  const lidas = [];
  let desde = 1;
  while (desde !== null) {
    const resposta = await fetch(`${servidor}/registro?${new URLSearchParams({ desde, limite: 1000 })}`, { cache: "no-store", referrerPolicy: "no-referrer", signal: AbortSignal.timeout?.(60000) });
    if (!resposta.ok) throw new Error(`o servidor respondeu ${resposta.status}`);
    const pagina = await resposta.json();
    if (!Array.isArray(pagina?.linhas)) throw new Error("o servidor não devolveu as linhas do registro");
    for (const l of pagina.linhas) lidas.push(l);
    const proximo = pagina.proximo ?? null;
    if (proximo !== null && !(Number.isSafeInteger(proximo) && proximo > desde)) throw new Error("a paginação do servidor não avança");
    desde = proximo;
    if (!aindaVale()) return null;
    andamento(`Baixando o registro: ${quantos(lidas.length, "linha", "linhas")}.`);
  }
  return lidas;
}

const SECOES = ["abertura", "registro", "ancoras-diarias", "busca", "recibo", "ancora", "ancora-resultado", "recibo-resultado", "repetir", "baixar"];

async function conferirTudo() {
  const minha = ++leitura;
  const aindaVale = () => minha === leitura;
  const { servidor, arquivo, conteudo } = origem;
  linhas = null;
  resultado = null;
  for (const id of SECOES) $(id).hidden = true;
  $("origem-atual").hidden = false;
  $("origem-atual").textContent = servidor ? `Registro lido de ${servidor}` : `Registro lido do arquivo ${arquivo}`;
  mostrarVeredito("carregando", "Carregando");
  $("veredito").append(el("p", { id: "andamento" }, servidor ? "Baixando o registro." : "Lendo o arquivo."));
  try {
    const lidas = servidor ? await baixarRegistro(servidor, aindaVale) : lerRegistroEmTexto(await conteudo.text());
    if (!aindaVale()) return;
    const nomes = { hashes: "Conferindo a corrente", sorteios: "Refazendo os sorteios" };
    const conferido = await verificarRegistro(lidas, {
      agora: servidor ? Date.now() : undefined, // de um arquivo, os prazos valem até a última linha dele
      aoProgredir: (fase, feito, total) => aindaVale() && andamento(`${nomes[fase]}: ${numero(feito)} de ${numero(total)}.`),
    });
    if (!aindaVale()) return;
    linhas = lidas;
    resultado = conferido;
    ancoras = ancoras.map((a) => conferirAncora(resultado, a));
    await atualizar();
    $("baixar").hidden = false;
  } catch (erro) {
    if (!aindaVale()) return;
    linhas = null;
    resultado = null;
    console.error(erro);
    mostrarVeredito("falha", "Falha ao conferir", `Nada foi conferido: ${erro.message}.`,
      servidor ? "Verifique o endereço e a conexão e tente de novo. O servidor também precisa aceitar leitura a partir deste site." : "Confira se o arquivo é mesmo um registro.");
    $("origem").open = true;
    if (resgatePedido) mostrarResgate(); // sem registro, o que foi dito dele deixa de valer
  }
  $("repetir").hidden = !servidor;
}

/** Confere os recibos (a assinatura é assíncrona) e desenha tudo. */
async function atualizar() {
  const atual = resultado;
  const conferidos = await Promise.all([...doEndereco("recibo"), ...recibosColados].map((r) => conferirRecibo(atual, r)));
  if (atual !== resultado) return;
  recibos = conferidos;
  desenhar();
  if (resgatePedido) await mostrarResgate();
}

// --- resgate -----------------------------------------------------------------------

const ESTADO_DO_RESGATE = { carta: "confere", falta_semente: "aguardando", invalido: "nao_confere", devolucao_devida: "devolucao_devida", devolvida: "confere" };
const DEVIDAS = ["devida", "devolucao_devida"];

function desenharCompra(c) {
  const s = c.situacaoNoRegistro;
  const estado = c.estado === "invalido" || s?.estado === "nao_confere" ? "nao_confere" : DEVIDAS.includes(s?.estado) ? s.estado
    : !c.assinaturaConferida ? "indefinido" : ESTADO_DO_RESGATE[c.estado];
  const nome = c.pedidoSeq === null ? "Compra sem número" : `Compra da linha ${c.pedidoSeq}`;
  const fala = {
    carta: `${s?.estado === "cancelado" ? "cancelada por quem comprou. A carta seria" : "a carta é"} ${c.carta}, de ${reais(c.valorCentavos)}.`,
    falta_semente: "tudo confere até aqui.",
    invalido: "não confere.",
    devolucao_devida: "a chave de cancelamento confere.",
    devolvida: "cancelada, e o dinheiro voltou.",
  }[c.estado];
  const frase = (t) => `${t.charAt(0).toUpperCase()}${t.slice(1)}.`;
  return el("li", { "data-estado": estado }, paragrafo(`${nome}: ${fala}`, "compra"),
    ...c.motivos.map((m) => paragrafo(frase(m), "secundario")),
    s ? paragrafo(`No registro: ${s.mensagem}.`, s.confere === false ? "retorno" : "secundario") : null);
}

/** Refaz as compras coladas. Com um registro aberto, ele também é consultado; sem registro e sem rede, funciona igual. */
async function mostrarResgate() {
  const pedido = resgatePedido;
  const r = await conferirResgate(pedido.conteudo, { registro: resultado, semente: pedido.semente });
  if (pedido !== resgatePedido) return;
  const retorno = $("retorno-resgate");
  retorno.toggleAttribute("data-estado", false);
  if (r.problema) retorno.dataset.estado = "nao_confere";
  const prontas = r.compras.filter((c) => c.estado === "carta").length;
  const devolucoes = r.compras.filter((c) => c.estado === "devolucao_devida" || c.estado === "devolvida").length;
  retorno.textContent = r.problema ? `Não deu para ler: ${r.problema}.` : `${quantos(r.compras.length, "compra lida", "compras lidas")}, ${numero(prontas)} com a carta refeita${devolucoes ? ` e ${quantos(devolucoes, "cancelada", "canceladas")}` : ""}.`;
  $("avisos-resgate").replaceChildren(...r.avisos.map((a) => paragrafo(`Atenção: ${a}.`, "atencao")));
  $("lista-resgate").replaceChildren(...r.compras.map(desenharCompra));
}

function guardarEmArquivo() {
  const corpo = `[\n${linhas.map((l) => JSON.stringify(l)).join(",\n")}\n]\n`;
  const url = URL.createObjectURL(new Blob([corpo], { type: "application/json" }));
  el("a", { href: url, download: `registro-ate-${resultado.cabeca.seq ?? "linha-ilegivel"}.json` }).click();
  setTimeout(() => URL.revokeObjectURL(url), 60000);
}

// --- veredito --------------------------------------------------------------------

function pedido() {
  const texto = busca.get("abertura");
  if (texto === null || texto.trim() === "") return { seq: null };
  return /^[1-9]\d{0,14}$/.test(texto.trim()) ? { seq: Number(texto) } : { seq: null, invalido: texto };
}

/** Endereço desta página para uma abertura (ou para o registro inteiro), sem perder servidor, âncoras e recibos. */
function endereco(seq = null, servidor = busca.get("servidor")) {
  const nova = new URLSearchParams();
  if (servidor) nova.set("servidor", servidor);
  if (seq !== null) nova.set("abertura", seq);
  for (const nome of ["ancora", "recibo"]) for (const v of doEndereco(nome)) nova.append(nome, v);
  return montarEndereco(nova);
}

const doEndereco = (nome) => busca.getAll(nome).filter((v) => v.trim() !== "");

const ESTADO_NA_TELA = { confere: "confere", cancelado: "confere", em_aberto: "confere", nao_confere: "nao_confere", devida: "devida", devolucao_devida: "devolucao_devida", sem_conferir: "indefinido" };
const FALA_DO_RECIBO = {
  confere: "Recibo confere", cancelado: "Recibo confere, compra cancelada", em_aberto: "Recibo confere", nao_confere: "Recibo não confere", devida: "Carta devida", devolucao_devida: "Devolução devida",
  sem_conferir: "Recibo: não deu para conferir aqui",
};
const falaDoRecibo = (r) => `${FALA_DO_RECIBO[r.estado]}: ${r.devida ? falaDaDevida(r.devida) + (r.demonstracao ? ` ${NAO_PEDI}` : "") : `${r.mensagem}.`}`;
const NAO_PEDI = "É compra de demonstração: a carta é escolhida, não sorteada. Se você não pediu demonstração, a casa trapaceou.";

const SEM_CARTA = {
  semente: "Qual carta é, só dá para saber com a semente da casa.",
  perdida: "Não dá para saber a carta: a casa disse que perdeu a semente.",
  invalida: "Não dá para saber a carta: a semente ou a tabela do registro não serve.",
};
function falaDaDevida(d) {
  if (d.devolucao) {
    return `A casa assinou a compra da linha ${d.pedidoSeq} ${ha(d.haS)}, você cancelou, e ela ainda não devolveu o preço pago, ${reais(d.precoCentavos)}.${d.assinaturaConferida ? "" : " A assinatura do recibo não deu para conferir aqui."}`;
  }
  return `A casa assinou a compra da linha ${d.pedidoSeq} ${ha(d.haS)} e ainda não entregou a carta. ${d.falta ? SEM_CARTA[d.falta] : `Pela conta, ela é ${d.carta}, de ${reais(d.valorCentavos)}.`}${d.assinaturaConferida ? "" : " A assinatura do recibo não deu para conferir aqui."}`;
}

function mostrarRecibos() {
  const caixa = $("recibo-resultado");
  caixa.hidden = recibos.length === 0;
  const pior = ["nao_confere", ...DEVIDAS, "sem_conferir"].map((estado) => recibos.find((r) => r.estado === estado)).find(Boolean) ?? recibos[0];
  if (pior) {
    caixa.dataset.estado = ESTADO_NA_TELA[pior.estado];
    const maus = recibos.filter((r) => r.confere !== true || r.demonstracao);
    caixa.toggleAttribute("data-demonstracao", pior.confere === true && maus.length > 0);
    const textos = maus.length ? maus.slice(0, 5).map(falaDoRecibo) : recibos.length === 1 ? [falaDoRecibo(pior)] : [`Os ${numero(recibos.length)} recibos conferem.`];
    if (maus.length > 5) textos.push(`E mais ${numero(maus.length - 5)} que pedem atenção. Veja a lista abaixo.`);
    caixa.replaceChildren(...textos.map((t) => paragrafo(t)));
  }
  $("lista-recibos").replaceChildren(...recibos.map((r) => el("li", {},
    el("span", { class: "selo", "data-estado": ESTADO_NA_TELA[r.estado], "data-demonstracao": r.confere && r.demonstracao ? "" : null }, falaDoRecibo(r)))));
}

function mostrarAncorasDoEndereco(conferidas) {
  const caixa = $("ancora-resultado");
  caixa.hidden = conferidas.length === 0;
  if (caixa.hidden) return;
  const ruim = conferidas.find((a) => !a.confere);
  caixa.dataset.estado = ruim ? "nao_confere" : "confere";
  caixa.textContent = ruim ? `Âncora não confere: ${ruim.mensagem}.` : `Âncora confere: ${conferidas.map((a) => a.mensagem).join("; ")}.`;
}

function desenhar() {
  const { seq, invalido } = pedido();
  const abertura = seq === null ? null : resultado.aberturas.get(seq) ?? null;
  const conferidas = doEndereco("ancora").map((a) => conferirAncora(resultado, a));
  mostrarAncorasDoEndereco(conferidas);
  mostrarRecibos();
  const ancoraRuim = [...conferidas, ...ancoras].find((a) => !a.confere);
  const reciboRuim = recibos.find((r) => r.estado === "nao_confere");
  const devidas = recibos.filter((r) => r.devida).map((r) => r.devida);
  const deFora = [ancoraRuim && `Âncora: ${ancoraRuim.mensagem}.`, reciboRuim && `Recibo: ${reciboRuim.mensagem}.`].filter(Boolean);
  if (devidas.length && !(resultado.ok && deFora.length === 0)) deFora.push(falaDaDevida(devidas[0]));
  const integro = resultado.ok && deFora.length === 0;
  const semConclusao = recibos.some((r) => r.confere === null) ? "O recibo não deu para conferir aqui: este navegador não sabe conferir a assinatura dele." : null;

  if (integro && devidas.length) vereditoDevida(devidas, abertura);
  else if (seq === null) vereditoDoRegistro(integro, deFora);
  else if (!abertura) vereditoSemAbertura(seq, integro, deFora);
  else vereditoDaAbertura(abertura, integro, deFora);

  if (semConclusao) $("veredito").append(paragrafo(semConclusao));
  // As demonstrações do registro aparecem junto de qualquer veredito, sem precisar abrir nada.
  for (const aviso of resultado.avisos.filter((a) => a.regra === "7")) {
    $("veredito").append(el("p", { class: "atencao" }, `Atenção: ${aviso.mensagem}.`));
  }

  desenharAbertura(abertura);
  desenharRegistro();
  desenharAncorasDiarias();
  $("busca").hidden = false;
  $("recibo").hidden = false;
  $("retorno-busca").textContent = invalido ? "O número no endereço não é válido. Mostrando o registro inteiro." : "";
  $("ancora").hidden = false;
  $("cabeca").textContent = resultado.cabeca.seq === null || !resultado.cabeca.hash ? "indisponível" : `${resultado.cabeca.seq}:${resultado.cabeca.hash}`;
}

const resumoDosErros = () => `${quantos(resultado.totalErros, "divergência encontrada", "divergências encontradas")} no registro.`;

/** Quantos pedidos esperam a carta, e o mais antigo deles. */
function falaDosAbertos() {
  const lista = resultado.pedidosAbertos;
  if (lista.length === 0) return null;
  const antigo = lista.reduce((pior, p) => ((p.haS ?? -1) > (pior.haS ?? -1) ? p : pior));
  const inicio = quantos(lista.length, "pedido em aberto", "pedidos em aberto");
  return lista.length === 1 ? `${inicio}, da linha ${antigo.pedidoSeq ?? "?"}, ${ha(antigo.haS)}.` : `${inicio}. O mais antigo é o da linha ${antigo.pedidoSeq ?? "?"}, ${ha(antigo.haS)}.`;
}

function vereditoDoRegistro(integro, deFora) {
  const c = resultado.contagens;
  if (!integro) {
    const semProva = c.semProva ? `${quantos(c.semProva, "abertura ficou", "aberturas ficaram")} sem prova: a casa perdeu a semente.` : null;
    return mostrarVeredito("nao_confere", "Não confere", resultado.totalErros ? resumoDosErros() : null, semProva, falaDosAbertos(), ...deFora);
  }
  const espera = c.aguardando ? `${quantos(c.aguardando, "abertura espera", "aberturas esperam")} a revelação da semente.` : null;
  const abertos = falaDosAbertos();
  const antigo = resultado.protocoloDesde === null ? "É um registro do protocolo antigo: sem pedido antes do sorteio, sem recibo e sem âncora diária." : null;
  if (c.recalculadas === 0 && c.aguardando > 0) {
    return mostrarVeredito("aguardando", "Aguardando", "A corrente do registro está íntegra, mas nenhum sorteio pode ser refeito ainda.", espera, abertos, antigo);
  }
  mostrarVeredito("confere", "Confere",
    c.recalculadas ? `${quantos(c.recalculadas, "sorteio refeito, com a mesma carta", "sorteios refeitos, todos com a mesma carta")}${c.forcadas ? ", sem contar as demonstrações" : ""}.` : c.forcadas ? "Nenhuma divergência, mas nenhum sorteio de verdade para refazer." : "Nenhuma divergência. Ainda não há sorteio para refazer.", espera, abertos, antigo);
}

/** O registro está coerente, mas a casa deve a carta, ou o dinheiro de um cancelamento, de uma compra que assinou. */
function vereditoDevida(devidas, abertura) {
  const [d, ...outras] = devidas;
  const [estado, titulo] = d.devolucao ? ["devolucao_devida", "A casa deve uma devolução"] : ["devida", outras.length && !outras.some((o) => o.devolucao) ? "A casa deve cartas" : "A casa deve uma carta"];
  mostrarVeredito(estado, titulo, falaDaDevida(d),
    `Abra a página de resgate do jogo e cole o seu texto de resgate. ${d.devolucao ? "O dinheiro volta para a conta que comprou." : "A compra continua valendo, e a casa não pode trocar a carta por dinheiro."}`,
    outras.length ? `Há mais ${quantos(outras.length, "compra sua nessa situação", "compras suas nessa situação")}. Veja a lista de recibos.` : null,
    abertura?.estado === "confere" ? `A abertura da linha ${abertura.seq} confere.` : null);
}

function vereditoSemAbertura(seq, integro, deFora) {
  const fim = resultado.cabeca.seq;
  if (fim !== null && seq > fim) {
    return mostrarVeredito("nao_confere", "Não confere", `O registro termina na linha ${fim}. A linha ${seq} não existe.`,
      "Se você recebeu esse número ao comprar um pacote, ela deveria estar aqui.");
  }
  const pedidoDaLinha = resultado.pedidos.get(seq);
  if (pedidoDaLinha) return vereditoDoPedido(pedidoDaLinha, integro, deFora);
  mostrarVeredito("nao_confere", "Não confere", `A linha ${seq} não é uma abertura de pacote. Confira o número.`);
}

function vereditoDoPedido({ seq, estado, desfechoSeq, protocolo, revelacaoSeq, cancelado }, integro, deFora) {
  const inicio = `A linha ${seq} é um pedido de compra, não a abertura.`;
  const [titulo, texto] = {
    abertura: ["É um pedido", `A abertura dele é a linha ${desfechoSeq}. Procure por ela.`],
    estorno: [cancelado ? "É um pedido cancelado" : "É um pedido estornado", cancelado
      ? `Quem comprou cancelou, e o dinheiro voltou na linha ${desfechoSeq}. A chave de cancelamento, que só o aparelho tinha, confere.`
      : `O dinheiro voltou na linha ${desfechoSeq}, sem sorteio.`],
    aberto: ["É um pedido em aberto", protocolo === "v2" && !revelacaoSeq
      ? `Está assim ${ha(resultado.pedidosAbertos.find((p) => p.pedidoSeq === seq)?.haS)}. Falta o seu aparelho enviar o segredo, ou a casa admitir que o recebeu. Abra o jogo de novo: ele envia sozinho. Se a carta não vier, use o resgate.`
      : "A casa tem 15 minutos para fazer o sorteio."],
    sem_desfecho: ["", "A casa aceitou a compra e não fez nem o sorteio nem o estorno dentro do prazo."],
  }[estado];
  if (integro) return mostrarVeredito("aguardando", titulo, inicio, texto);
  mostrarVeredito("nao_confere", "Não confere", inicio, texto, resultado.totalErros ? resumoDosErros() : null, ...deFora);
}

function vereditoDaAbertura(a, integro, deFora) {
  const demonstracao = a.forcada ? "Esta é uma abertura de demonstração e não vale como sorteio: a carta mostrada foi escolhida. Se você não pediu demonstração, a casa trapaceou." : null;
  if (a.estado === "sem_prova") {
    return mostrarVeredito("sem_prova", "Sem prova", "A casa disse que perdeu a semente deste sorteio. Sem ela, ninguém consegue conferir se a carta foi mesmo sorteada, nem agora nem depois.",
      "A falha é da casa, não sua.", ...deFora, demonstracao);
  }
  if (a.estado === "nao_confere") {
    return mostrarVeredito("nao_confere", "Não confere", "Há problema nesta abertura. Veja abaixo o que está errado.", demonstracao);
  }
  if (!integro) {
    return mostrarVeredito("nao_confere", "Não confere",
      a.revelada ? "A conta desta abertura bate, mas o registro em volta dela tem problema." : "Esta abertura ainda espera a semente, e o registro em volta dela tem problema.",
      resultado.totalErros ? resumoDosErros() : null, ...deFora, demonstracao);
  }
  if (!a.revelada) {
    return mostrarVeredito("aguardando", "Aguardando", "A semente desta abertura ainda é secreta. Para conferir, troque a semente no jogo: a antiga é revelada na hora.", demonstracao);
  }
  if (a.forcada) {
    return mostrarVeredito("confere", "Confere, mas é demonstração", demonstracao,
      `Carta mostrada: ${a.cartaMostrada}. O sorteio de verdade daria ${a.cartaRecalculada}, como está no registro.`);
  }
  mostrarVeredito("confere", "Confere", `A carta ${a.cartaRegistrada} é a que o sorteio tinha de dar. A conta refeita aqui bate com o registro.`);
}

// --- passo a passo de uma abertura -------------------------------------------------

const SELOS = { certo: ["confere", "Certo"], errado: ["nao_confere", "Errado"], falta: ["aguardando", "Falta"], nunca: ["sem_prova", "Sem prova"] };

/** `valor`: true, false, null (ainda não dá para saber) ou "nunca" (não vai dar para saber). */
function passo(titulo, valor, texto, ...detalhes) {
  const [estado, selo] = SELOS[valor === null ? "falta" : valor === "nunca" ? "nunca" : valor ? "certo" : "errado"];
  return el("li", {},
    el("div", { class: "cabeca-passo" }, el("h3", {}, titulo), el("span", { class: "selo", "data-estado": estado }, selo)),
    paragrafo(texto, "secundario"),
    detalhes.length ? el("dl", {}, ...detalhes) : null);
}

function desenharAbertura(a) {
  $("abertura").hidden = !a;
  if (!a) return;
  $("titulo-abertura").textContent = `Abertura da linha ${a.seq}, passo a passo`;
  const e = a.etapas;
  const perdida = Boolean(a.seqPerda) && !a.revelada;
  const semSemente = perdida ? "Não dá para fazer: a casa perdeu a semente." : "Só dá para fazer depois que a semente for revelada.";
  const oQueDa = (etapa) => (etapa === null && perdida ? "nunca" : etapa);

  const passos = el("ol", { class: "passos" },
    passo("Compromisso publicado antes", e.compromissoAntes,
      e.compromissoAntes
        ? "No registro, a impressão digital (hash) da semente secreta aparece antes do seu texto. Trocar a semente depois disso mudaria o hash e apareceria aqui."
        : "Não há um compromisso único, publicado antes da ativação e igual ao citado na abertura.",
      par("Publicado na", naLinha(a.seqCompromisso, a.compromissoEm)),
      par("Compromisso", a.compromisso ?? "não encontrado", true),
      par("O seu texto entrou depois, na", naLinha(a.seqAtivacao, a.ativacaoEm)),
      par("Seu texto (client_seed)", a.clientSeed === null ? "não encontrado" : String(a.clientSeed), true)),
    ...(e.pedidoAntes === undefined ? [] : [passo("Pedido registrado antes do sorteio", e.pedidoAntes,
      e.pedidoAntes
        ? "A sua compra entrou no registro antes da carta, com tudo o que decide o sorteio. Se a casa sumisse com a carta depois, o pedido ficaria aqui, sem resposta."
        : "Não há um pedido registrado antes, só desta abertura e igual a ela. A casa pode ter olhado a carta antes de aceitar a compra.",
      par("Pedido na", a.pedidoSeq === null ? "não encontrado" : naLinha(a.pedidoSeq, a.pedidoEm)),
      par("Sorteio na", naLinha(a.seq, a.criadoEm)))]),
    ...(e.segredoBate === undefined ? [] : [passo("Segredo do seu aparelho", e.segredoBate,
      e.segredoBate
        ? "Na compra, o seu aparelho mandou só o hash de um número secreto. O número foi entregue depois do recibo e bate com o hash. Sem ele, a casa não tinha como saber a carta quando aceitou a compra."
        : "O segredo desta abertura não é o que o seu pedido prometeu. A carta não veio do sorteio combinado.",
      par("Hash prometido no pedido", a.compromissoPedido ?? "não encontrado", true),
      par("Segredo", String(a.segredoPedido ?? "não encontrado"), true),
      ...(a.seqRevelacaoPedido ? [par("Entregue antes da carta, na", `linha ${a.seqRevelacaoPedido}`)] : []))]),
    passo("Semente revelada", oQueDa(a.revelada ? true : null),
      a.revelada ? "A casa abriu o segredo depois das aberturas. Agora qualquer pessoa refaz a conta."
        : perdida ? "A casa disse que perdeu a semente. Ela devia ter guardado: sem a semente, este sorteio nunca vai ter prova."
        : "A casa só revela a semente quando você troca de semente, porque quem a conhece prevê as próximas cartas. No jogo, abra Prova, toque em Trocar semente e volte aqui.",
      ...(a.revelada ? [par("Revelada na", naLinha(a.seqRevelacao, a.revelacaoEm)), par("Semente", String(a.sementeRevelada), true)] : perdida ? [par("Declarada perdida na", naLinha(a.seqPerda, a.perdaEm))] : [])),
    passo("A semente é a prometida", oQueDa(e.sementeBate),
      e.sementeBate === null ? semSemente : e.sementeBate ? "O SHA-256 da semente revelada é igual ao compromisso." : "O SHA-256 da semente revelada é diferente do compromisso.",
      ...(a.hashDaSemente ? [par("SHA-256 calculado aqui", a.hashDaSemente, true)] : [])),
    passo("Tabela de chances publicada antes", e.tabelaAntes,
      e.tabelaAntes ? "As chances usadas são as que valiam na hora da compra, publicadas antes dela." : "A tabela citada não é a que valia na hora, ou tem problema na publicação.",
      ...(a.seqTabela === null ? [] : [par("Publicada na", naLinha(a.seqTabela, a.tabelaEm)), par("Versão", `${a.versao}, vale desde ${quando(a.tabelaValeDesde)}`)]),
      par("Hash da tabela", String(a.tabelaHash ?? "não encontrado"), true)),
    passo("Tabela publicada antes da sua semente", e.tabelaAntesDaSemente,
      e.tabelaAntesDaSemente
        ? "A tabela já estava publicada quando a sua semente (o seu texto) passou a existir no registro. Assim a tabela não foi montada sob medida para um texto que a casa já conhecia."
        : "A sua semente (o seu texto) já estava em uso quando esta tabela foi publicada ou conferida, ou falta uma dessas linhas. A casa poderia ter escolhido a tabela já sabendo o que sairia.",
      par("Tabela publicada na", a.seqTabela === null ? "não encontrada" : `linha ${a.seqTabela}`),
      ...(a.seqConferencia ? [par("Última decisão sobre qual tabela vale", `linha ${a.seqConferencia}`)] : []),
      par("Sua semente entrou na", a.seqAtivacao === null ? "não encontrada" : `linha ${a.seqAtivacao}`)),
    passo("Conta refeita", oQueDa(e.contaRefeita),
      e.contaRefeita === null ? semSemente
        : e.contaRefeita ? `Seu navegador misturou a semente com a mensagem abaixo e chegou à posição ${numero(a.indice)} de ${numero(a.total)} na tabela.`
          : "Falta uma semente ou uma tabela válida para refazer a conta.",
      ...(a.hmac ? [contaCompleta(a)] : [])),
    passo("Carta", oQueDa(e.cartaBate),
      e.cartaBate === null ? semSemente : e.cartaBate ? a.forcada ? "A conta bate com a carta sorteada no registro, mas a carta mostrada foi escolhida." : "A carta da conta é a mesma do registro." : "A carta da conta não é a do registro.",
      par("Pela conta", a.cartaRecalculada ?? (perdida ? "não dá para saber" : "ainda não dá para saber")),
      par(a.forcada ? "Sorteada, no registro" : "No registro", a.forcada ? String(a.cartaRegistrada) : `${a.cartaRegistrada} (${reais(a.valorCentavos)})`),
      ...(a.forcada ? [par("Mostrada na demonstração", `${a.cartaMostrada} (${reais(a.valorCentavos)})`)] : [])));

  $("corpo-abertura").replaceChildren(
    paragrafo(`Comprada em ${quando(a.criadoEm)} pelo jogador ${a.jogador}, abertura número ${Number.isSafeInteger(a.nonce) ? a.nonce + 1 : "?"} do par ${a.par}, por ${reais(a.precoCentavos)}.`, "secundario"),
    ...(a.problemas.length ? [el("h3", {}, "O que está errado"), listaDeErros(a.problemas)] : []),
    passos,
    el("p", {}, el("a", { href: endereco() }, "Ver só o registro inteiro")));
}

function contaCompleta(a) {
  return el("details", {}, el("summary", {}, "Ver a conta completa"),
    el("dl", {},
      par(a.protocolo === "v2" ? "Mensagem (v2 : seu texto : número da abertura : pacote : tabela : segredo)" : "Mensagem (seu texto : número da abertura : pacote : tabela)", a.mensagem, true),
      par("HMAC-SHA256 da mensagem, com a semente como chave", a.hmac, true),
      par(`Número tirado do bloco ${a.bloco + 1} do HMAC (6 bytes)`, String(a.r), true),
      par("Resto da divisão pela soma dos pesos", `${a.r} mod ${a.total} = ${a.indice}`, true)));
}

// --- resumo do registro ---------------------------------------------------------------

const NOME_DO_ESTADO = { confere: "Confere", nao_confere: "Não confere", aguardando: "Aguardando", sem_prova: "Sem prova", forcada: "Demonstração" };

function listaDeErros(erros) {
  return el("ul", { class: "lista" }, ...erros.map((e) => el("li", {}, el("strong", {}, e.seq === null ? "Registro: " : `Linha ${e.seq}: `), e.mensagem)));
}

function desenharRegistro() {
  const c = resultado.contagens;
  const n = (nome, valor) => par(nome, numero(valor));
  const partes = [
    el("dl", { class: "numeros" }, n("Linhas", resultado.linhas), n("Aberturas", c.aberturas), n("Refeitas", c.recalculadas), n("Aguardando", c.aguardando),
      n("Demonstrações", c.forcadas), n("Sementes reveladas", c.sementesReveladas), n("Tabelas", c.tabelas), n("Divergências", resultado.totalErros)),
  ];
  if (resultado.protocoloDesde !== null) {
    const p = c.pedidos;
    partes[0].append(n("Pedidos", p.total), n("Em aberto", p.abertos), n("Estornados", p.estornados), n("Sem desfecho", p.semDesfecho), n("Aberturas sem prova", c.semProva));
  }
  if (resultado.segredoDesde !== null) partes[0].append(n("Sorteios com segredo", c.aberturasPorSorteio.v2), n("Sorteios antigos", c.aberturasPorSorteio.v1));
  if (resultado.protocoloDesde !== null) partes.push(...pendencias());
  partes.push(paragrafo(origem.servidor ? `Prazos medidos contra a hora de agora, ${quando(resultado.referencia)}.` : `Prazos medidos até a última linha do arquivo, de ${quando(resultado.referencia)}.`, "secundario"));
  const publicado = resultado.verificadorPublicado;
  if (publicado) {
    partes.push(el("details", {}, el("summary", {}, "Esta cópia do verificador é a publicada?"),
      paragrafo("O jogo anotou no registro o hash do arquivo do verificador. Baixe esta página, calcule o SHA-256 dela e compare."),
      el("dl", {}, par("Publicado na", naLinha(publicado.seq, publicado.criadoEm)), par("Arquivo", `${publicado.arquivo}, ${publicado.bytes} bytes`), par("SHA-256", String(publicado.sha256), true))));
  }
  if (c.impossiveis) partes.push(paragrafo(`${quantos(c.impossiveis, "abertura ficou", "aberturas ficaram")} sem conta: falta semente ou tabela válida.`));
  if (resultado.totalErros) {
    const lista = el("details", { open: "" }, el("summary", {}, "Divergências"), listaDeErros(resultado.erros));
    if (resultado.totalErros > resultado.erros.length) lista.append(paragrafo(`E mais ${numero(resultado.totalErros - resultado.erros.length)}.`));
    partes.push(lista);
  }
  if (resultado.totalAvisos) {
    partes.push(el("details", {}, el("summary", {}, `Avisos que não reprovam (${numero(resultado.totalAvisos)})`), listaDeErros(resultado.avisos)));
  }
  if (c.aberturas) partes.push(ultimasAberturas());
  $("corpo-registro").replaceChildren(...partes);
  $("registro").hidden = false;
}

/** Lista curta à vista, com o resto recolhido. O título aparece mesmo quando não há nada. */
function listaAVista(id, titulo, itens, vazio) {
  const resto = itens.slice(PENDENCIAS_A_VISTA);
  return el("div", { id, class: "pendencia" }, el("h3", {}, `${titulo} (${numero(itens.length)})`),
    itens.length ? el("ul", { class: "lista" }, ...itens.slice(0, PENDENCIAS_A_VISTA)) : paragrafo(vazio, "secundario"),
    resto.length ? el("details", {}, el("summary", {}, `Ver mais ${numero(resto.length)}`), el("ul", { class: "lista" }, ...resto)) : null);
}

function falaDoEstorno(e) {
  if (e.motivo === "semente_ilegivel") return ["nao_confere", "A casa disse que perdeu a semente."];
  if (e.motivo !== "cancelado_pelo_jogador") return ["nao_confere", `Motivo que não existe nas regras: ${e.motivo}.`];
  return resultado.pedidos.get(e.pedidoSeq)?.cancelado ? [null, "Cancelado por quem comprou."] : ["nao_confere", "A casa diz que quem comprou cancelou, mas não confere."];
}

/** O que a casa deve ou devolveu fica sempre à vista: pedidos em aberto, estornos e resgates. */
function pendencias() {
  const abertos = resultado.pedidosAbertos.map((p) => el("li", {},
    el("div", { class: "cabeca-passo" }, el("strong", {}, `Linha ${p.pedidoSeq ?? "?"}`), el("span", { class: "selo", "data-estado": "aguardando" }, ha(p.haS))),
    paragrafo(`Jogador ${p.jogador}, desde ${quando(p.desde)}.${p.segredoNoRegistro === null ? "" : p.segredoNoRegistro ? " O segredo já está no registro." : " O segredo ainda não está no registro."}`, "secundario")));
  const estornos = [...resultado.cancelamentos].reverse().map((e) => {
    const [estado, fala] = falaDoEstorno(e);
    return el("li", {},
      el("div", { class: "cabeca-passo" }, el("strong", {}, `Linha ${e.estornoSeq ?? "?"}`), el("span", { class: "selo", "data-estado": estado }, reais(e.valorCentavos))),
      paragrafo(`Jogador ${e.jogador}, pedido da linha ${e.pedidoSeq ?? "?"}. ${fala}`, "secundario"));
  });
  const { total, maiorEsperaS } = resultado.contagens.resgates;
  return [
    listaAVista("pedidos-abertos", "Pedidos em aberto", abertos, "Nenhum: toda compra já teve resposta."),
    listaAVista("cancelamentos", "Cancelamentos e estornos", estornos, "Nenhum."),
    el("div", { id: "resgates", class: "pendencia" }, el("h3", {}, `Resgates (${numero(total)})`),
      paragrafo(total === 0 ? "Nenhuma carta precisou da página de resgate."
        : `${maiorEsperaS === null ? "Nenhum recebeu a carta ainda." : `A maior espera entre a compra e a carta foi de ${duracao(maiorEsperaS)}.`} Muitos resgates com espera longa são mau sinal.`, "secundario")),
  ];
}

// --- âncoras diárias ---------------------------------------------------------------------

function falaDaAncora(a) {
  if (a.estado === "confirmada") return ["confere", "Confirmada", `Bloco ${numero(a.altura)} do Bitcoin, de ${quando(a.blocoEm)}. As linhas até a ${a.ateSeq} já existiam nessa hora.`];
  if (a.estado === "pendente") return ["aguardando", "Pendente", "Ainda não prova nada: o carimbo espera entrar num bloco do Bitcoin. Costuma levar algumas horas."];
  return ["nao_confere", "Inválida", "Esta âncora não prova nada. O motivo está nas divergências."];
}

function desenharAncorasDiarias() {
  $("ancoras-diarias").hidden = resultado.protocoloDesde === null;
  const itens = [...resultado.ancorasDiarias].reverse().map((a) => {
    const [estado, selo, texto] = falaDaAncora(a);
    const data = /^(\d{4})-(\d{2})-(\d{2})$/.exec(a.dia);
    return el("li", {},
      el("div", { class: "cabeca-passo" }, el("strong", {}, data ? `${data[3]}/${data[2]}/${data[1]}` : "Dia inválido"), el("span", { class: "selo", "data-estado": estado }, selo)),
      paragrafo(`${texto} Linha ${a.seq ?? "?"}.`, "secundario"));
  });
  const antigas = itens.slice(ANCORAS_A_VISTA);
  $("corpo-ancoras-diarias").replaceChildren(
    itens.length ? el("ul", { class: "lista" }, ...itens.slice(0, ANCORAS_A_VISTA)) : paragrafo("Ainda não há nenhuma."),
    ...(antigas.length ? [el("details", {}, el("summary", {}, `Mais antigas (${numero(antigas.length)})`), el("ul", { class: "lista" }, ...antigas))] : []));
}

function ultimasAberturas() {
  const todas = [...resultado.aberturas.values()].reverse();
  const visiveis = todas.slice(0, aberturasAVista).map((a) => el("li", {},
    el("div", { class: "cabeca-passo" },
      el("a", { href: endereco(a.seq) }, `Linha ${a.seq}: ${a.cartaMostrada}`),
      el("span", { class: "selo", "data-estado": a.estado }, NOME_DO_ESTADO[a.estado]))));
  const caixa = el("details", aberturasAVista > ABERTURAS_POR_VEZ ? { open: "" } : {}, el("summary", {}, "Últimas aberturas"), el("ul", { class: "lista" }, ...visiveis));
  if (todas.length > aberturasAVista) {
    const mais = el("button", { type: "button", class: "discreto" }, "Mostrar mais");
    mais.addEventListener("click", () => {
      aberturasAVista += ABERTURAS_POR_VEZ;
      caixa.replaceWith(ultimasAberturas());
    });
    caixa.append(mais);
  }
  return caixa;
}

// --- eventos ----------------------------------------------------------------------------

/** `nova` vem de montarEndereco: "?..." com ou sem "#...". */
function mudarEndereco(nova) {
  const [antes, depois = ""] = nova.slice(1).split("#");
  busca = new URLSearchParams([...new URLSearchParams(antes), ...new URLSearchParams(depois)]);
  try {
    history.pushState(null, "", nova === "?" ? location.pathname : nova);
  } catch {
    // iframe que não deixa mexer no histórico: a página segue pela variável `busca`
  }
}

async function irPara(nova) {
  mudarEndereco(nova);
  await atualizar();
  $("veredito").focus({ preventScroll: true });
  $("veredito").scrollIntoView({ block: "start" });
}

document.addEventListener("click", (evento) => {
  const link = evento.target.closest?.('a[href^="?"]');
  if (!link || !resultado || evento.ctrlKey || evento.metaKey || evento.shiftKey) return;
  evento.preventDefault();
  irPara(link.getAttribute("href"));
});

$("form-busca").addEventListener("submit", (evento) => {
  evento.preventDefault();
  const texto = $("numero").value.trim();
  if (!/^[1-9]\d{0,14}$/.test(texto)) {
    $("retorno-busca").textContent = "Digite só o número da linha, por exemplo 42.";
    return;
  }
  irPara(endereco(Number(texto)));
});

$("form-ancora").addEventListener("submit", (evento) => {
  evento.preventDefault();
  const retorno = $("retorno-ancora");
  const lida = lerAncora($("texto-ancora").value);
  if (!lida) {
    retorno.removeAttribute("data-estado");
    retorno.textContent = "Não entendi. O formato é o número da linha, dois-pontos e os 64 caracteres do hash.";
    return;
  }
  const conferida = conferirAncora(resultado, lida);
  ancoras = [conferida]; // a última colada é a que vale para o veredito
  desenhar();
  retorno.dataset.estado = conferida.confere ? "confere" : "nao_confere";
  retorno.textContent = `${conferida.confere ? "Confere" : "Não confere"}: ${conferida.mensagem}.`;
});

$("form-recibo").addEventListener("submit", async (evento) => {
  evento.preventDefault();
  const retorno = $("retorno-recibo");
  const lidos = separarRecibos($("texto-recibo").value);
  const ilegiveis = lidos.filter((r) => !lerRecibo(r)).length;
  if (lidos.length === 0 || ilegiveis === lidos.length) {
    retorno.textContent = "Não entendi. Cada recibo tem quatro partes separadas por dois-pontos: linha, hash, assinatura e chave. O segredo, se houver, é a quinta.";
    return;
  }
  recibosColados = lidos; // a última colagem é a que vale para o veredito
  await atualizar();
  retorno.textContent = `${quantos(lidos.length, "recibo conferido", "recibos conferidos")}.`;
});

$("form-resgate").addEventListener("submit", async (evento) => {
  evento.preventDefault();
  resgatePedido = { conteudo: $("texto-resgate").value, semente: $("semente-resgate").value };
  await mostrarResgate();
});

$("form-servidor").addEventListener("submit", (evento) => {
  evento.preventDefault();
  const servidor = lerServidor($("servidor").value);
  if (!servidor) {
    $("retorno-servidor").textContent = "Não entendi. Use um endereço que comece com https://.";
    return;
  }
  mudarEndereco(endereco(pedido().seq, servidor));
  lerDe({ servidor });
});

$("arquivo").addEventListener("change", (evento) => {
  lerArquivo(evento.target.files[0]);
  evento.target.value = ""; // escolher o mesmo arquivo de novo também conta
});
addEventListener("dragover", (evento) => {
  if (!evento.dataTransfer?.types.includes("Files")) return;
  evento.preventDefault();
  document.body.classList.add("soltando");
});
addEventListener("dragleave", (evento) => {
  if (!evento.relatedTarget) document.body.classList.remove("soltando");
});
addEventListener("drop", (evento) => {
  document.body.classList.remove("soltando");
  if (!evento.dataTransfer?.files.length) return;
  evento.preventDefault();
  lerArquivo(evento.dataTransfer.files[0]);
});

$("repetir").addEventListener("click", conferirTudo);
$("baixar").addEventListener("click", guardarEmArquivo);
/** Voltar, avançar ou mudar o que vem depois do #: a página é a mesma, com outros parâmetros. */
function enderecoMudou() {
  const nova = lerEndereco();
  if (nova.toString() === busca.toString()) return;
  busca = nova;
  esconderRecibos();
  const servidor = lerServidor(busca.get("servidor") ?? "");
  if (servidor && servidor !== origem?.servidor) lerDe({ servidor });
  else if (resultado) atualizar();
}
addEventListener("popstate", enderecoMudou);
addEventListener("hashchange", enderecoMudou);

esconderRecibos();
comecar();
