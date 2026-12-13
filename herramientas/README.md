# Herramientas de publicación

Generan la versión pública cifrada (solo lectura) de la tesorería a partir de la página editable en Claude.

| Archivo | Para qué sirve |
|---|---|
| `publicar.sh` | Cifra, prueba y deja lista la página en `../index.html`. No hace commit ni push. |
| `encrypt.js` | Cifrado AES-256-GCM con PBKDF2-SHA256 (600.000 iteraciones), CSP con hashes, fuentes embebidas. |
| `test.js` | 30 pruebas funcionales y de seguridad con Playwright (clave incorrecta, recordar, olvidar, CSP, etc.). |
| `salt.b64` | Sal del cifrado. No es secreta (va dentro de la página publicada). Mantenerla hace que "Recordar en este dispositivo" siga funcionando entre publicaciones. Si se cambia la clave, conviene borrarla para generar una nueva. |
| `logo.webp` | Logo para la pantalla de acceso. |

## Uso

```bash
# fuente.html = HTML actual del artefacto "Tesorería 8° B" en Claude
CLAVE='la clave del curso' bash herramientas/publicar.sh /ruta/fuente.html
git add index.html && git commit -m "Actualiza datos" && git push
```

La clave **nunca** se guarda en archivos ni en commits: se entrega solo por la variable `CLAVE`.

En el HTML publicado se quitan antes de cifrar: el modo edición (queda `soloLectura: true`), el enlace privado a la página pública (`urlPublica`) y las fuentes de Google (se embeben).
