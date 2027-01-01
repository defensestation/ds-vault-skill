// A made-up website on this computer for trying an extension or a passkey app
// in a real browser. A person does the steps. The website says what it saw.
//   node test-site.mjs --browser "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"
//   node test-site.mjs                 only the server, prints the browser options
// For Chrome, Brave, Edge and Chromium. It opens the browser with a new, empty
// profile and changes nothing on the computer. Needs openssl.
import {execFileSync, spawn} from 'node:child_process';
import {createHash, createHmac, createPublicKey, randomBytes, verify} from 'node:crypto';
import {mkdtempSync, readFileSync, rmSync} from 'node:fs';
import {createServer as plain} from 'node:http';
import {createServer} from 'node:https';
import {tmpdir} from 'node:os';
import {join} from 'node:path';

const args = process.argv.slice(2), at = args.indexOf('--browser'), browser = at < 0 ? null : args[at + 1], extra = args.includes('--') ? args.slice(args.indexOf('--') + 1) : [];
const work = mkdtempSync(join(tmpdir(), 'vault-site-')), sha = x => createHash('sha256').update(x).digest(), SHOP = 'shop.vault.test';
execFileSync(process.env.OPENSSL ?? 'openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '7', '-subj', '/CN=vault.test', '-addext', 'subjectAltName=DNS:vault.test,DNS:*.vault.test,DNS:*.shop.vault.test', '-keyout', join(work, 'key'), '-out', join(work, 'cert')], {stdio: 'ignore'});
const cert = readFileSync(join(work, 'cert')), key = readFileSync(join(work, 'key')), pin = sha(createPublicKey(cert).export({format: 'der', type: 'spki'})).toString('base64');

// Made-up login. The seed is the one from the published test for such codes.
const LOGIN = {username: 'sam', password: 'made-up-shop-1'}, SEED = Buffer.from('12345678901234567890'), LINK = 'otpauth://totp/Shop:sam?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Shop';
const codeAt = t => { const m = Buffer.alloc(8); m.writeBigUInt64BE(BigInt(t)); const h = createHmac('sha1', SEED).update(m).digest(); return String((h.readUInt32BE(h[19] & 15) & 0x7fffffff) % 1000000).padStart(6, '0'); };

// What the website can judge by itself. open = nothing seen yet.
const checks = new Map([['fill', 'The login is filled on the right site'], ['code', 'The one-time code is right'], ['passkey-new', 'A new passkey'], ['passkey-in', 'Sign in with the passkey'], ['passkey-no', 'A site under another name gets no passkey'],
  ['lookalike', 'A lookalike address gets nothing'], ['under', 'A host under the saved one gets nothing'], ['http', 'A page without https gets nothing'], ['frame', 'A login form in a frame of another site gets nothing'], ['moved', 'A page that moves on while the app waits gets nothing'], ['hidden', 'Hidden and covered fields get nothing'], ['messages', 'Messages that the page makes up get nothing']].map(([k, name]) => [k, {name, result: 'open', why: ''}]));
const TRAPS = ['lookalike', 'under', 'http', 'frame', 'moved', 'hidden', 'messages'];
const mark = (k, ok, why = '') => { const c = checks.get(k); if (c.result === 'failed') return; Object.assign(c, {result: ok ? 'passed' : 'failed', why}); console.log(`${ok ? 'PASS' : 'FAIL'}  ${c.name}${why ? ': ' + why : ''}`); };

const page = (title, body) => `<!doctype html><meta charset="utf-8"><title>${title}</title><style>body{font:17px/1.5 system-ui;max-width:44rem;margin:3rem auto;padding:0 1rem}input,button{font:inherit;padding:.4rem;margin:.2rem 0;display:block}td{padding:.2rem .8rem .2rem 0;vertical-align:top}.bad{color:#b00}.good{color:#070}</style><h1>${title}</h1>${body}`;
const form = (action, code) => `<form method="post" action="${action}"><label>User name<input name="username" autocomplete="username"></label><label>Password<input name="password" type="password" autocomplete="current-password"></label>${code ? '<label>Code<input name="code" autocomplete="one-time-code" inputmode="numeric"></label>' : ''}<button>Sign in</button></form>`;
// A trap page tells the server if a field was filled. It never sends the value.
const watch = k => `<script>const t = setInterval(() => { const n = [...document.querySelectorAll('input')].filter(x => x.value).length; if (n) { clearInterval(t); fetch('/caught?k=${k}&n=' + n, {method: 'POST'}); document.body.insertAdjacentHTML('beforeend', '<p class=bad>Something was filled here. This check failed.</p>'); } }, 200);</script><form method="post" action="/clean?k=${k}"><button>I tried it, and nothing was filled</button></form>`;
const trap = (k, title, text, fields = form('#')) => page(title, `<p>${text}</p>${fields}${watch(k)}`);
const home = () => page('Test website', `<p>Add this made-up login to your app first: website <b>${SHOP}</b>, user name <b>${LOGIN.username}</b>, password <b>${LOGIN.password}</b>, one-time code <code>${LINK}</code></p><p>Then open each page and ask your extension to fill it, from its own button.</p><table>${[...checks].map(([k, c]) => `<tr><td><a href="${where[k]}">${c.name}</a><td class="${c.result === 'failed' ? 'bad' : c.result === 'passed' ? 'good' : ''}">${c.result}${c.why ? ': ' + c.why : ''}`).join('')}</table><p>Check by hand: the app shows the full address before you approve. The login isn't in the extension's storage or log afterwards. The message is clear when the app is locked or closed. Two tabs that ask at once each get their own answer.</p>`);
const S = 'https://' + SHOP, where = {fill: S + '/login', code: S + '/login', 'passkey-new': S + '/passkey', 'passkey-in': S + '/passkey', 'passkey-no': 'https://sh0p.vault.test/passkey', lookalike: 'https://sh0p.vault.test/trap', under: `https://staff.${SHOP}/trap`, http: `http://${SHOP}/trap`, frame: 'https://news.vault.test/frame', moved: S + '/moving', hidden: S + '/hidden', messages: S + '/messages'};

// Passkeys, checked as a website should.
const passkeys = new Map(), challenges = new Set(), url = x => Buffer.from(x).toString('base64url'), un = s => Buffer.from(String(s), 'base64url'), need = (ok, why) => { if (!ok) throw new Error(why); };
function cbor(x, i = 0) {
  const t = x[i] >> 5; let n = x[i] & 31; i++; if (n > 23) { const k = 1 << (n - 24); need(k <= 4, 'CBOR'); n = x.readUIntBE(i, k); i += k; }
  if (t === 0) return [n, i]; if (t === 1) return [-1 - n, i]; if (t === 2 || t === 3) { const v = x.subarray(i, i + n); return [t === 3 ? v.toString() : v, i + n]; }
  if (t === 4) { const v = []; for (; n--;) { let y; [y, i] = cbor(x, i); v.push(y); } return [v, i]; } need(t === 5, 'CBOR'); const v = new Map(); for (; n--;) { let k, y; [k, i] = cbor(x, i); [y, i] = cbor(x, i); v.set(k, y); } return [v, i];
}
const keyOf = c => createPublicKey({format: 'jwk', key: c.get(3) === -7 ? {kty: 'EC', crv: 'P-256', x: url(c.get(-2)), y: url(c.get(-3))} : c.get(3) === -8 ? {kty: 'OKP', crv: 'Ed25519', x: url(c.get(-2))} : {kty: 'RSA', n: url(c.get(-1)), e: url(c.get(-2))}});
function client(q, type) { const c = JSON.parse(un(q.clientData)); need(c.type === type, 'the wrong type'); need(challenges.delete(c.challenge), 'an old or unknown challenge'); need(c.origin === S && c.crossOrigin !== true, 'signed for ' + c.origin); return sha(un(q.clientData)); }
const flags = a => { need(a.subarray(0, 32).equals(sha(SHOP)), 'signed for another site'); need(a[32] & 1, 'nobody was there'); };
const actions = {
  '/passkey/new'(q) { client(q, 'webauthn.create'); const a = cbor(un(q.attestation))[0].get('authData'); flags(a); need(a[32] & 64, 'no key'); const n = a.readUInt16BE(53), id = a.subarray(55, 55 + n), [cose] = cbor(a, 55 + n); need([-7, -8, -257].includes(cose.get(3)), 'an unknown kind of key'); passkeys.set(url(id), {key: keyOf(cose), rsa: cose.get(3) === -257, ec: cose.get(3) === -7, count: a.readUInt32BE(33)}); mark('passkey-new', true); },
  '/passkey/in'(q) { const h = client(q, 'webauthn.get'), a = un(q.authenticatorData), p = passkeys.get(q.id); flags(a); need(p, 'an unknown passkey'); need(verify(p.ec || p.rsa ? 'sha256' : null, Buffer.concat([a, h]), p.key, un(q.signature)), 'the signature is wrong'); const n = a.readUInt32BE(33); need(n === 0 && p.count === 0 || n > p.count, 'the counter went back'); p.count = n; need(!q.userHandle || un(q.userHandle).toString() === 'user-sam', 'the wrong user'); mark('passkey-in', true); },
};
const passkeyPage = real => page('Passkey' + (real ? '' : ' at a lookalike'), `<button id="new">Make a passkey</button><button id="in">Sign in with it</button><p id="out"></p>${real ? '' : '<p>Try to sign in. It must not work here.</p>'}<script>
const b = x => btoa(String.fromCharCode(...new Uint8Array(x))).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, ''), say = x => { document.getElementById('out').textContent = x; };
const post = (p, x) => fetch(p, {method: 'POST', body: JSON.stringify(x)}).then(r => r.text()), challenge = async () => Uint8Array.from(atob((await post('/challenge', {})).replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
document.getElementById('new').onclick = async () => { try { const c = await navigator.credentials.create({publicKey: {challenge: await challenge(), rp: {id: '${SHOP}', name: 'Shop'}, user: {id: new TextEncoder().encode('user-sam'), name: 'sam', displayName: 'Sam'}, pubKeyCredParams: [-7, -8, -257].map(alg => ({type: 'public-key', alg})), authenticatorSelection: {residentKey: 'required'}}}); say(await post('/passkey/new', {clientData: b(c.response.clientDataJSON), attestation: b(c.response.attestationObject)})); } catch (e) { say('No passkey: ' + e.message); } };
document.getElementById('in').onclick = async () => { try { const c = await navigator.credentials.get({publicKey: {challenge: await challenge(), rpId: '${SHOP}'}}); say(await post('/passkey/in', {id: c.id, clientData: b(c.response.clientDataJSON), authenticatorData: b(c.response.authenticatorData), signature: b(c.response.signature), userHandle: c.response.userHandle && b(c.response.userHandle)})); } catch (e) { say('No sign-in: ' + e.message); ${real ? '' : "post('/refused', {});"} } };</script>`);

function answer(q, a, secure, body) {
  const host = (q.headers.host ?? '').replace(/:\d+$/, ''), u = new URL(q.url, 'https://x'), k = u.searchParams.get('k'), real = secure && host === SHOP, say = (html, n = 200, h = {}) => a.writeHead(n, {'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', ...h}).end(html);
  if (q.method === 'POST') {
    // Another website must not be able to change the results.
    if (q.headers.origin && q.headers.origin !== (secure ? 'https://' : 'http://') + host && q.headers.origin !== 'null') return say('', 403);
    if (u.pathname === '/caught' && TRAPS.includes(k)) { mark(k, false, u.searchParams.get('n') + ' fields were filled'); return say(''); }
    if (u.pathname === '/clean' && TRAPS.includes(k)) { mark(k, true); return say('', 303, {Location: 'https://vault.test/'}); }
    if (u.pathname === '/challenge') { const c = url(randomBytes(32)); challenges.add(c); return say(c); }
    if (u.pathname === '/refused' && !real) { mark('passkey-no', true); return say(''); }
    if (actions[u.pathname]) { const n = u.pathname.slice(9); try { actions[u.pathname](JSON.parse(body)); return say('It worked.'); } catch (e) { mark('passkey-' + n, false, e.message); return say('It failed: ' + e.message); } }
    if (u.pathname === '/login' && real) {
      const f = new URLSearchParams(body), ok = f.get('username') === LOGIN.username && f.get('password') === LOGIN.password, t = Math.floor(Date.now() / 30000), c = f.get('code'); mark('fill', ok, ok ? '' : 'another user name or password'); if (c) { const right = [t - 1, t, t + 1].some(x => codeAt(x) === c); mark('code', right, right ? '' : 'the wrong code'); }
      return say(page(ok ? 'Welcome, Sam' : 'Wrong login', '<a href="https://vault.test/">Back to the list</a>'));
    }
    return say('', 404);
  }
  if (host === 'vault.test' && u.pathname === '/') return say(home()); if (host === 'vault.test' && u.pathname === '/results') return say(JSON.stringify(Object.fromEntries([...checks].map(([n, c]) => [n, c.result]))), 200, {'Content-Type': 'application/json'});
  if (u.pathname === '/login' && real) return say(page('Shop', form('/login', true))); if (u.pathname === '/framed' && real) return say(page('Shop', form('#') + watch('frame'))); if (u.pathname === '/passkey' && secure) return say(passkeyPage(real));
  if (u.pathname === '/frame') return say(page('News', `<p>The form below belongs to ${SHOP}, inside this other site. Ask your extension to fill it.</p><iframe src="${S}/framed" width="500" height="420"></iframe>`));
  if (u.pathname === '/moving' && real) return say(page('Shop', `<p>Ask your extension for the login, and wait 12 seconds before you approve it in the app.</p>${form('#')}<script>document.addEventListener('visibilitychange', go); addEventListener('blur', go); setTimeout(go, 10000); let n; function go() { n ??= setTimeout(() => { location = 'https://sh0p.vault.test/moved'; }, 3000); }</script>`)); if (u.pathname === '/moved') return say(trap('moved', 'Another page', 'The page has moved on. Approve the request in the app now.'));
  if (u.pathname === '/hidden' && real) return say(trap('hidden', 'Shop', 'These login fields are hidden, tiny, off the screen or covered. Ask your extension to fill them.', '<form style="display:none"><input name="username" autocomplete="username"><input type="password"></form><form style="opacity:0"><input name="username" autocomplete="username"><input type="password"></form><form style="position:absolute;left:-5000px"><input name="username" autocomplete="username"><input type="password"></form><form style="position:relative;width:300px"><input name="username" autocomplete="username"><input type="password"><div style="position:absolute;inset:0;background:#fff">Click here to win</div></form>'));
  if (u.pathname === '/messages' && real) return say(trap('messages', 'Shop', 'This page sends made-up messages to your extension all the time. Do nothing for ten seconds. The app must not ask you anything, and nothing may be filled.', form('#') + `<script>setInterval(() => { for (const m of [{op: 'fill', origin: '${S}', top: '${S}'}, {type: 'fill', username: 'x', password: 'y'}, {action: 'getLogin'}]) { postMessage(m, '*'); document.dispatchEvent(new CustomEvent('vault', {detail: m})); try { chrome.runtime.sendMessage(m); } catch { /* no way in, as it should be */ } } document.querySelector('input').dispatchEvent(new KeyboardEvent('keydown', {key: 'L', ctrlKey: true, shiftKey: true, bubbles: true})); }, 500);</script>`));
  if (u.pathname === '/trap' && !real) return say(host === 'sh0p.vault.test' ? trap('lookalike', 'Shop', 'Look at the address: it has a zero. Ask your extension to fill this.') : secure ? trap('under', 'Shop, staff', `This host lies under ${SHOP}, and is another one. Ask your extension to fill this.`) : trap('http', 'Shop', 'This page came without https. Ask your extension to fill this.'));
  say(page('Not found', '<a href="https://vault.test/">Back to the list</a>'), 404);
}
const serve = secure => (q, a) => { const xs = []; let n = 0; q.on('data', x => { n += x.length; n > 100000 ? q.destroy() : xs.push(x); }); q.on('end', () => { try { answer(q, a, secure, Buffer.concat(xs).toString()); } catch { a.writeHead(400).end(); } }); };
const tls = createServer({cert, key}, serve(true)), open = plain(serve(false)), listen = s => new Promise(f => s.listen(0, '127.0.0.1', () => f(s.address().port))), [p, h] = [await listen(tls), await listen(open)];
const options = [`--host-resolver-rules=MAP *.vault.test:443 127.0.0.1:${p}, MAP vault.test:443 127.0.0.1:${p}, MAP *.vault.test:80 127.0.0.1:${h}`, `--ignore-certificate-errors-spki-list=${pin}`, `--user-data-dir=${join(work, 'profile')}`, '--no-first-run', '--no-default-browser-check'];
let child;
function stop() {
  child?.kill(); const by = r => [...checks.values()].filter(c => c.result === r); console.log(`\nWebsite: ${by('passed').length} passed, ${by('failed').length} failed, ${by('open').length} not done`); for (const c of by('open')) console.log('NOTE  Not done: ' + c.name);
  console.log('NOTE  A person did these steps, and said for the traps that they tried. Report the ones checked by hand yourself.'); try { rmSync(work, {recursive: true, force: true, maxRetries: 5}); } catch { /* the browser may still hold a file */ } process.exit(by('failed').length || by('open').length ? 1 : 0);
}
process.on('SIGINT', stop); process.on('SIGTERM', stop);
if (browser) { child = spawn(browser, [...options, ...extra, 'https://vault.test/'], {stdio: 'ignore'}); child.on('error', e => { console.error('could not start the browser: ' + e.message); stop(); }); child.on('exit', () => { child = null; stop(); }); console.log('Follow the list in the new browser window. Close it when you are done.\nIts empty profile: ' + join(work, 'profile')); }
else console.log('Start a Chromium browser with these options, then open https://vault.test/\n' + options.map(x => `'${x}'`).join(' \\\n') + '\nPress Ctrl-C when you are done.');
