# Verificador dos sorteios

Confere, no seu navegador, o registro público do jogo Pacotes de Cartas: refaz cada sorteio, os prazos, os saldos e os recibos. Não usa nenhum código do servidor do jogo e não manda nada para lugar nenhum além de baixar o registro que você escolher.

- **Página:** publicada por este repositório. Em `sha256.txt`, ao lado dela, está o resumo do arquivo; ele tem de ser igual ao da última linha `verificador_publicado` do registro.
- **Linha de comando:** `node verificador/verificar.mjs https://endereco-do-jogo` (Node 22 ou mais novo, sem instalar nada).
- **Resgate:** `node verificador/verificar.mjs --resgate resgate.txt --semente <hex>` diz a carta que uma compra tinha de dar, sem servidor nenhum.
- **As regras:** [formato-registro.md](formato-registro.md). Quem quiser escrever o próprio verificador precisa só dela.

Não afiliado às editoras das cartas.
