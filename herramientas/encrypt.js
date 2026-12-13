// Genera la versión pública cifrada (solo lectura) de la tesorería.
// Uso: CLAVE=... node encrypt.js entrada.html salida.html logo.webp
// La clave se lee solo de la variable de entorno; nunca se escribe en disco.
const fs = require('fs');
const path = require('path');
const { webcrypto: crypto, createHash } = require('crypto');
const [, , inp, out, logo] = process.argv;
const pass = process.env.CLAVE;
if (!pass) { console.error('Falta CLAVE'); process.exit(1); }

const ITER = 600000;          // PBKDF2-SHA256 (recomendación OWASP 2023)
const DB = 'aerp2030';        // IndexedDB donde se guarda la CryptoKey no exportable
const LEGACY = 'aerp2030-k';  // clave antigua en localStorage: se borra siempre
const FONTS = path.join(__dirname, 'node_modules', '@fontsource');

const b64 = u => Buffer.from(u).toString('base64');
const sha = s => "'sha256-" + createHash('sha256').update(s, 'utf8').digest('base64') + "'";
const font = (fam, file, w) => `@font-face{font-family:"${fam}";font-style:normal;font-weight:${w};font-display:swap;src:url(data:font/woff2;base64,${fs.readFileSync(path.join(FONTS, file)).toString('base64')}) format("woff2")}`;
// Scripts que el navegador ejecuta (los application/json no se ejecutan y no necesitan hash)
const execScripts = h => [...h.matchAll(/<script(?![^>]*type="application\/json")[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1]);
const cspFor = hashes => [
  "default-src 'none'",
  "script-src " + hashes.join(' '),
  "style-src 'unsafe-inline'",
  "img-src data: blob:",
  "font-src data:",
  "connect-src 'none'",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
].join('; ');

(async () => {
  // 1. Contenido interior: solo lectura, sin Google Fonts, fuentes embebidas, misma CSP
  let html = fs.readFileSync(inp, 'utf8');
  html = html.replace('"soloLectura":false', '"soloLectura":true');
  if (!html.includes('"soloLectura":true')) throw new Error('No se pudo marcar solo lectura');
  // El enlace a la página pública es solo para el tesorero: se quita de los datos publicados
  html = html.replace(/(<script type="application\/json" id="data">)([\s\S]*?)(<\/script>)/, (m, a, j, c) => {
    const d = JSON.parse(j); delete d.urlPublica; return a + JSON.stringify(d).replace(/</g, '\\u003c') + c;
  });
  if (html.includes('urlPublica":"')) throw new Error('No se pudo quitar urlPublica');
  const before = html.length;
  html = html.replace(/<link id="fonts"[^>]*>\n?/, '');
  if (html.length === before) throw new Error('No se encontró el enlace a Google Fonts');
  if (/fonts\.googleapis|fonts\.gstatic/.test(html.replace(/<script id="app-js">[\s\S]*?<\/script>/, ''))) throw new Error('Quedan referencias a Google Fonts');
  const faces = [
    font('Inter', 'inter/files/inter-latin-400-normal.woff2', 400),
    font('Inter', 'inter/files/inter-latin-600-normal.woff2', 600),
    font('Inter', 'inter/files/inter-latin-700-normal.woff2', 700),
    font('Source Serif 4', 'source-serif-4/files/source-serif-4-latin-600-normal.woff2', 600),
  ].join('\n');
  const innerHashes = execScripts(html).map(sha);
  html = html.replace('<meta charset="utf-8">', `<meta charset="utf-8">\n<meta http-equiv="Content-Security-Policy" content="${cspFor(innerHashes)}">\n<style>${faces}</style>`);
  if (!html.includes('Content-Security-Policy')) throw new Error('No se pudo insertar la CSP interior');

  // 2. Cifrado: sal guardada (para que "recordar" sobreviva a las actualizaciones), IV nuevo siempre
  const saltFile = path.join(__dirname, 'salt.b64');
  let salt;
  if (fs.existsSync(saltFile)) salt = new Uint8Array(Buffer.from(fs.readFileSync(saltFile, 'utf8').trim(), 'base64'));
  else { salt = crypto.getRandomValues(new Uint8Array(16)); fs.writeFileSync(saltFile, b64(salt)); }
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pass), 'PBKDF2', false, ['deriveKey']);
  const key = await crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: ITER, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(html)));
  const data = JSON.stringify({ s: b64(salt), i: b64(iv), c: b64(ct), n: ITER });

  // 3. Pantalla de acceso
  const js = `
{
const D=${data};
const DB=${JSON.stringify(DB)},LEGACY=${JSON.stringify(LEGACY)};
const u=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const K=document.getElementById('k'),E=document.getElementById('eye'),SL=document.getElementById('slash'),F=document.getElementById('f'),B=document.getElementById('b'),ER=document.getElementById('e'),REC=document.getElementById('rec');
try{localStorage.removeItem(LEGACY)}catch(e){}
const idb=()=>new Promise((res,rej)=>{const q=indexedDB.open(DB,1);q.onupgradeneeded=()=>q.result.createObjectStore('k');q.onsuccess=()=>res(q.result);q.onerror=()=>rej(q.error)});
async function kGet(){const d=await idb();return new Promise((res,rej)=>{const t=d.transaction('k').objectStore('k').get('key');t.onsuccess=()=>{d.close();res(t.result||null)};t.onerror=()=>{d.close();rej(t.error)}})}
async function kPut(k){const d=await idb();return new Promise((res,rej)=>{const t=d.transaction('k','readwrite');t.objectStore('k').put(k,'key');t.oncomplete=()=>{d.close();res()};t.onerror=()=>{d.close();rej(t.error)}})}
const kDel=()=>new Promise(res=>{try{const q=indexedDB.deleteDatabase(DB);q.onsuccess=q.onerror=q.onblocked=()=>res()}catch(e){res()}});
async function open(key,ok){const pt=await crypto.subtle.decrypt({name:'AES-GCM',iv:u(D.i)},key,u(D.c));if(ok)await ok();const h=new TextDecoder().decode(pt);document.open();document.write(h);document.close()}
async function derive(p){const b=await crypto.subtle.importKey('raw',new TextEncoder().encode(p),'PBKDF2',false,['deriveKey']);return crypto.subtle.deriveKey({name:'PBKDF2',salt:u(D.s),iterations:D.n,hash:'SHA-256'},b,{name:'AES-GCM',length:256},false,['decrypt'])}
SL.style.display='none';
E.addEventListener('click',()=>{const show=K.type==='password';K.type=show?'text':'password';E.setAttribute('aria-pressed',String(show));E.setAttribute('aria-label',show?'Ocultar clave':'Mostrar clave');SL.style.display=show?'':'none';K.focus()});
(async()=>{let k=null;try{k=await kGet()}catch(e){}if(!k)return;try{await open(k)}catch(e){await kDel()}})();
F.addEventListener('submit',async ev=>{ev.preventDefault();B.disabled=true;B.textContent='Abriendo…';ER.textContent='';
 try{const k=await derive(K.value);await open(k,async()=>{if(REC.checked){try{await kPut(k)}catch(_){}}else{await kDel()}})}
 catch(err){ER.textContent='Clave incorrecta. Intenta de nuevo.';B.disabled=false;B.textContent='Entrar'}});
}
`;
  // document.open() conserva la CSP del documento exterior: debe permitir también los scripts interiores
  const outerCsp = cspFor([sha(js), ...innerHashes]);
  const logo64 = fs.readFileSync(logo).toString('base64');

  const page = `<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="${outerCsp}">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark">
<meta name="darkreader-lock">
<meta name="robots" content="noindex,nofollow">
<meta name="referrer" content="no-referrer">
<title>Tesorería apoderados</title>
<style>
:root{color-scheme:light dark;--bg:light-dark(#faf9f5,#1f1e1d);--card:light-dark(#fff,#262624);--ink:light-dark(#141413,#f0eee6);--mut:light-dark(#65645e,#a6a39a);--line:light-dark(#e6e3d9,#3a3935);--acc:light-dark(#c15f3c,#d97757);--on:light-dark(#fff,#1f1e1d)}
*{box-sizing:border-box}
html,body{margin:0;height:100%}
body{background:var(--bg);color:var(--ink);font:16px/1.55 -apple-system,system-ui,"Segoe UI",Roboto,sans-serif;display:grid;place-items:center;padding:24px 16px}
.box{width:100%;max-width:380px;background:var(--card);border:1px solid var(--line);border-radius:18px;padding:28px 24px;text-align:center}
img{width:96px;height:96px;border-radius:16px;background:#fff;padding:4px;border:1px solid var(--line)}
h1{font-family:Georgia,"Times New Roman",serif;font-weight:600;font-size:30px;line-height:1.1;margin:16px 0 6px;letter-spacing:-.015em}
p{margin:0 0 20px;color:var(--mut)}
.pw{position:relative}
.pw input{width:100%;min-height:48px;font:inherit;font-size:16px;padding:10px 52px 10px 12px;border:1px solid var(--line);border-radius:10px;background:var(--bg);color:var(--ink)}
.eye{position:absolute;right:2px;top:2px;width:44px;height:44px;margin:0;padding:0;display:grid;place-items:center;background:transparent;color:var(--mut);border:0;border-radius:8px;cursor:pointer}
.eye svg{width:22px;height:22px}
button.go{width:100%;min-height:48px;margin-top:12px;font:inherit;font-weight:600;border:0;border-radius:10px;background:var(--acc);color:var(--on);cursor:pointer}
label.r{display:flex;gap:8px;align-items:center;justify-content:center;margin-top:14px;font-size:14px;color:var(--mut)}
.err{color:var(--acc);min-height:1.5em;margin:10px 0 0;font-size:14px}
:focus-visible{outline:3px solid color-mix(in srgb,var(--acc) 50%,transparent);outline-offset:2px}
</style>
</head>
<body>
<form class="box" id="f">
<img alt="Aldea Educativa Hoŋa'a o te Mana" src="data:image/webp;base64,${logo64}">
<h1>Tesorería de apoderados</h1>
<p>Generación 2030, Aldea Educativa Rapa Nui. Ingresa la clave del curso.</p>
<div class="pw"><input type="password" id="k" autocomplete="current-password" placeholder="Clave" aria-label="Clave" required><button type="button" class="eye" id="eye" aria-label="Mostrar clave" aria-pressed="false"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/><path id="slash" d="M3 3l18 18"/></svg></button></div>
<button type="submit" class="go" id="b">Entrar</button>
<label class="r"><input type="checkbox" id="rec">Recordar en este dispositivo</label>
<p class="err" id="e" role="alert"></p>
</form>
<script>${js}</script>
</body>
</html>
`;
  if (!outerCsp.includes(sha(execScripts(page)[0]))) throw new Error('El hash del script exterior no coincide con la CSP');
  if (/googleapis|gstatic/.test(page)) throw new Error('Quedan referencias a Google en la página exterior');
  fs.writeFileSync(out, page);
  console.log('ok', page.length, 'bytes; iteraciones', ITER, '; scripts permitidos', innerHashes.length + 1);
})().catch(e => { console.error(e.message); process.exit(1); });
