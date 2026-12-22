#!/usr/bin/env node
// Junta index.html, pagina.js e nucleo.js num HTML único, legível e sem dependência externa.
// Mesma entrada, mesmos bytes: não entra data, versão nem caminho.
//
//   node montar.mjs SAIDA.html     imprime "sha256  bytes"
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const IMPORTACAO = /^import \{([^}]+)\} from "\.\/nucleo\.js";\n/m;
const MARCA_DO_SCRIPT = '<script type="module" src="./pagina.js"></script>';
const MARCA_DO_INICIO = '<meta charset="utf-8">\n';

const ler = (nome) => readFileSync(new URL(nome, import.meta.url), "utf8").replace(/\r\n?/g, "\n");

/** Troca um trecho que tem de aparecer exatamente uma vez. */
function trocar(texto, trecho, novo) {
  const partes = texto.split(trecho);
  if (partes.length !== 2) throw new Error(`esperava um único "${trecho.trim()}" e achei ${partes.length - 1}`);
  return partes.join(novo);
}

/** O núcleo fica dentro de uma função, com os nomes dele separados dos da página. */
function juntarScripts(nucleo, pagina) {
  const importacao = IMPORTACAO.exec(pagina);
  if (!importacao) throw new Error("pagina.js não importa o núcleo do jeito esperado");
  const exportados = [];
  const semExport = nucleo.replace(/^export (?=(?:async function|function|const|class) (\w+))/gm, (_, nome) => {
    exportados.push(nome);
    return "";
  });
  const usados = importacao[1].split(",").map((n) => n.trim()).filter(Boolean);
  for (const nome of usados) if (!exportados.includes(nome)) throw new Error(`o núcleo não exporta ${nome}`);
  const script = `
// ===== nucleo.js =====
const nucleo = (() => {
${semExport}
return { ${exportados.join(", ")} };
})();

// ===== pagina.js =====
const { ${usados.join(", ")} } = nucleo;
${pagina.replace(IMPORTACAO, "")}`;
  if (/^\s*(?:import|export)\b/m.test(script) || /\bimport\s*[.(]/.test(script)) throw new Error("sobrou import ou export no script");
  if (/<\/script|<!--/i.test(script)) throw new Error("o script tem um trecho que fecharia a marca <script>");
  return script;
}

export function montar({ html, pagina, nucleo } = { html: ler("index.html"), pagina: ler("pagina.js"), nucleo: ler("nucleo.js") }) {
  const script = juntarScripts(nucleo, pagina);
  const hash = createHash("sha256").update(script).digest("base64");
  const politica = [
    "default-src 'none'",
    `script-src 'sha256-${hash}'`,
    "style-src 'unsafe-inline'",
    "img-src data:",
    "connect-src 'self' https: http://localhost:* http://127.0.0.1:*",
    "base-uri 'none'",
    "form-action 'none'",
  ].join("; ");
  const comPolitica = trocar(html, MARCA_DO_INICIO, `${MARCA_DO_INICIO}<meta http-equiv="Content-Security-Policy" content="${politica}">\n`);
  return trocar(comPolitica, MARCA_DO_SCRIPT, `<script type="module">${script}</script>`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const saida = process.argv[2];
  if (!saida || process.argv.length !== 3) {
    console.error("uso: node montar.mjs SAIDA.html");
    process.exitCode = 2;
  } else {
    const bytes = Buffer.from(montar());
    writeFileSync(saida, bytes);
    console.log(`${createHash("sha256").update(bytes).digest("hex")}  ${bytes.length}`);
  }
}
