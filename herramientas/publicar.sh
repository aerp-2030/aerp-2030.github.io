#!/usr/bin/env bash
# Genera la versión pública cifrada, la prueba y la deja lista en index.html (raíz del repositorio).
# Uso:  CLAVE='...' bash herramientas/publicar.sh RUTA/fuente.html
#   fuente.html = HTML actual de la página de Claude (artefacto "Tesorería 8° B").
# No hace commit ni push: eso se hace aparte, después de revisar el resultado.
set -euo pipefail
H="$(cd "$(dirname "$0")" && pwd)"; RAIZ="$(dirname "$H")"
FUENTE="${1:?Falta la ruta del HTML fuente}"
: "${CLAVE:?Falta la variable CLAVE}"
[ -d "$H/node_modules/@fontsource" ] || (cd "$H" && npm install --silent --no-audit --no-fund)
node "$H/encrypt.js" "$FUENTE" "$RAIZ/index.html" "$H/logo.webp"
# Copias para las pruebas: A = publicada, B = misma clave con IV nuevo, C = otra clave
cp "$RAIZ/index.html" /tmp/pubA.html
node "$H/encrypt.js" "$FUENTE" /tmp/pubB.html "$H/logo.webp" >/dev/null
CLAVE="otra-clave-de-prueba-$RANDOM" node "$H/encrypt.js" "$FUENTE" /tmp/pubC.html "$H/logo.webp" >/dev/null
node "$H/test.js" | tee /tmp/resultado-pruebas.txt
if grep -q FALLA /tmp/resultado-pruebas.txt; then echo "HAY PRUEBAS FALLIDAS: no publicar"; exit 1; fi
if grep -qF "$CLAVE" "$RAIZ/index.html"; then echo "LA CLAVE APARECE EN EL ARCHIVO: no publicar"; exit 1; fi
echo "Listo para publicar: $(git -C "$RAIZ" status --short | tr '\n' ' ')"
