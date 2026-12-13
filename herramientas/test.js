// Pruebas funcionales y de seguridad de la página cifrada. Clave por variable de entorno CLAVE.
let pw; try { pw = require('playwright'); } catch (e) { pw = require('/opt/npm-tools/node_modules/playwright'); }
const { chromium } = pw;
const http = require('http'), fs = require('fs');
const PASS = process.env.CLAVE;
let file = '/tmp/pubA.html';
const res = [];
const ok = (name, cond, extra = '') => res.push(`${cond ? 'OK   ' : 'FALLA'} ${name}${extra ? ' — ' + extra : ''}`);

(async () => {
  const srv = http.createServer((q, r) => { r.setHeader('content-type', 'text/html'); r.end(fs.readFileSync(file)); }).listen(8780);
  const URL = 'http://localhost:8780/';
  const b = await chromium.launch();
  const ctx = await b.newContext({ viewport: { width: 400, height: 850 }, acceptDownloads: true });
  const external = [], csp = [], errs = [];
  ctx.on('request', r => { if (!r.url().startsWith(URL) && !r.url().startsWith('data:') && !r.url().startsWith('blob:')) external.push(r.url()); });
  const watch = p => { p.on('console', m => { if (/Content Security Policy|Refused/.test(m.text())) csp.push(m.text().slice(0, 160)); }); p.on('pageerror', e => errs.push(e.message)); };
  const hasKey = p => p.evaluate(() => new Promise(r => { const q = indexedDB.open('aerp2030', 1); q.onupgradeneeded = () => q.result.createObjectStore('k'); q.onsuccess = () => { const d = q.result; const t = d.transaction('k').objectStore('k').get('key'); t.onsuccess = () => { const v = t.result; d.close(); r(v ? { type: v.type, extractable: v.extractable, usages: v.usages } : null); }; }; }));
  const opened = async p => !!(await p.$('#sTotal'));

  // 0. Clave antigua en localStorage se elimina al cargar
  let p = await ctx.newPage(); watch(p);
  await p.goto(URL); await p.evaluate(() => localStorage.setItem('aerp2030-k', 'AAAA')); await p.reload(); await p.waitForTimeout(500);
  ok('Clave antigua de localStorage eliminada al cargar', (await p.evaluate(() => localStorage.getItem('aerp2030-k'))) === null);

  // 1. Clave incorrecta
  await p.fill('#k', 'incorrecta'); await p.click('#b'); await p.waitForTimeout(2500);
  ok('Clave incorrecta rechazada', (await p.textContent('#e')).includes('incorrecta') && !(await opened(p)));
  ok('Clave incorrecta no guarda nada', (await hasKey(p)) === null);

  // 2. Clave correcta sin recordar
  await p.fill('#k', PASS); await p.click('#b'); await p.waitForTimeout(3000);
  ok('Clave correcta abre la página', await opened(p));
  ok('Sin "recordar" no se guarda la clave', (await hasKey(p)) === null);
  await p.goto(URL); await p.waitForTimeout(1500);
  ok('Sin "recordar", al recargar pide clave', !(await opened(p)));

  // 3. Con recordar
  await p.fill('#k', PASS); await p.check('#rec'); await p.click('#b'); await p.waitForTimeout(3000);
  const k = await hasKey(p);
  ok('Con "recordar" se guarda CryptoKey en IndexedDB', !!k, JSON.stringify(k));
  ok('La clave guardada no es exportable', k && k.extractable === false);
  ok('La clave guardada solo permite descifrar', k && k.usages.join() === 'decrypt');
  ok('Nada en localStorage', (await p.evaluate(() => localStorage.length)) === 0);
  const exp = await p.evaluate(() => new Promise(r => { const q = indexedDB.open('aerp2030', 1); q.onsuccess = () => { const t = q.result.transaction('k').objectStore('k').get('key'); t.onsuccess = async () => { try { await crypto.subtle.exportKey('raw', t.result); r('exportó'); } catch (e) { r('rechazado: ' + e.name); } }; }; }));
  ok('Intentar exportar la clave falla', exp.startsWith('rechazado'), exp);
  await p.goto(URL); await p.waitForTimeout(3000);
  ok('Con "recordar", al recargar abre sola', await opened(p));

  // 4. Actualización (misma clave, IV nuevo)
  file = '/tmp/pubB.html';
  ok('IV distinto entre publicaciones', fs.readFileSync('/tmp/pubA.html', 'utf8').match(/"i":"([^"]+)"/)[1] !== fs.readFileSync('/tmp/pubB.html', 'utf8').match(/"i":"([^"]+)"/)[1]);
  await p.goto(URL); await p.waitForTimeout(3000);
  ok('Tras actualizar, la clave recordada sigue sirviendo', await opened(p));

  // 5. Funciones de la página descifrada bajo la CSP
  for (const t of ['cuotas', 'rendicion', 'libro']) { await p.click(`[data-t=${t}]`); await p.waitForTimeout(200); }
  await p.click('#cNext'); await p.waitForTimeout(500); await p.click('[data-c="4"]'); await p.waitForTimeout(500);
  await p.click('[data-a=a16]');
  ok('Carrusel y círculos funcionan', (await p.textContent('#dotInfo')).includes('Makohe'));
  await p.click('[data-t=rendicion]'); await p.click('.doc summary'); await p.waitForTimeout(300);
  ok('Imagen de respaldo se carga (data:)', (await p.$eval('.doc img', i => i.naturalWidth)) > 0);
  const [dl] = await Promise.all([p.waitForEvent('download', { timeout: 5000 }).catch(() => null), p.click('#rCsv')]);
  ok('Descarga CSV funciona', !!dl, dl ? dl.suggestedFilename() : '');
  const fontsOk = await p.evaluate(async () => { await document.fonts.ready; return ['600 20px "Source Serif 4"', '400 16px Inter'].map(f => document.fonts.check(f)); });
  ok('Fuentes embebidas cargadas', fontsOk.every(Boolean), JSON.stringify(fontsOk));
  ok('Modo solo lectura (sin formulario ni Ajustes)', !(await p.isVisible('#fMov')) && !(await p.isVisible('[data-t=ajustes]')));
  ok('Sin bloqueos CSP en el uso normal', csp.length === 0, csp.slice(0, 2).join(' | '));
  const cspBefore = csp.length;
  // Un script inyectado debe ser bloqueado por la CSP
  const injected = await p.evaluate(() => { window.__x = 0; const s = document.createElement('script'); s.textContent = 'window.__x=1'; document.body.appendChild(s); return window.__x; });
  ok('CSP bloquea scripts inyectados', injected === 0);
  const fx = await p.evaluate(async () => { try { await fetch('https://example.com'); return 'permitido'; } catch (e) { return 'bloqueado'; } });
  ok('CSP bloquea conexiones externas', fx === 'bloqueado');

  // 6. Olvidar este dispositivo
  ok('Botón "Olvidar este dispositivo" visible', await p.isVisible('#forget'));
  await p.click('#forget'); await p.waitForTimeout(800);
  ok('Olvidar borra la clave', (await hasKey(p)) === null);
  await p.goto(URL); await p.waitForTimeout(1500);
  ok('Tras olvidar, pide clave', !(await opened(p)));

  // 7. Cambio de clave: la clave recordada vieja se descarta
  await p.fill('#k', PASS); await p.check('#rec'); await p.click('#b'); await p.waitForTimeout(3000);
  file = '/tmp/pubC.html';
  await p.goto(URL); await p.waitForTimeout(3000);
  ok('Con otra clave publicada, pide clave de nuevo', !(await opened(p)));
  ok('Y descarta la clave recordada vieja', (await hasKey(p)) === null);

  ok('Sin conexiones externas', external.length === 0, external.slice(0, 3).join(' '));
  ok('La CSP registró el bloqueo de las pruebas de ataque', csp.length > cspBefore, (csp.length - cspBefore) + ' bloqueos');
  ok('Sin errores de JavaScript', errs.length === 0, errs.slice(0, 3).join(' | '));
  console.log(res.join('\n'));
  srv.close(); await b.close();
})();
