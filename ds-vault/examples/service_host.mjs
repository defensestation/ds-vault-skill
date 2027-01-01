// An example of the host's side of format/services.md: the session, the checks
// and the answers. It holds no vault code. The host gives it these functions:
//   encapsulate(kemKey)  gives [secret, kem], see "Two methods" in the format
//   locked()             true if the root isn't in memory
//   register             registerAccess(...) shared across sessions of this unlocked vault
//   use(q, work, mode)   checks every permission against the latest accepted state,
//                        requires a standing permission if mode is 'standing', calls
//                        work({values, revision}) for the answer, counts the use
//                        or spends the approval on disk, and only then returns
//                        the answer, 'later' or null
//   end(q)               gives a temporary login back
//   question(q)          for ask and asked, see "Asking a person" below
// See references/services.md for what is left to do in a real host.
import {connect as tls} from 'node:tls';
import {createCipheriv, createDecipheriv, createHash, createPrivateKey, createPublicKey, hkdfSync, randomBytes, sign, timingSafeEqual} from 'node:crypto';

const D = 'vaults/cloud/1/', cat = (...x) => Buffer.concat(x.map(v => Buffer.from(v)));
const u32 = n => { const x = Buffer.alloc(4); x.writeUInt32BE(n); return x; }, u64 = n => { const x = Buffer.alloc(8); x.writeBigUInt64BE(BigInt(n)); return x; };
const digest = x => createHash('sha384').update(x).digest(), hash = (label, x) => digest(cat(D, label, [0], x));
const kdf = (key, label, context, n) => Buffer.from(hkdfSync('sha384', key, Buffer.alloc(0), cat(D, label, [0], context), n));
const need = (ok, why) => { if (!ok) throw new Error(why); }, header = kind => cat('VLTC', [1, kind, 1, 0]);
const url = x => (Buffer.isBuffer(x) ? x : Buffer.from(x)).toString('base64url');

function crypt(encrypt, key, label, salt, aad, x) {
  const k = kdf(key, label, digest(cat(u32(salt.length), salt, aad)), 44);
  const c = (encrypt ? createCipheriv : createDecipheriv)('aes-256-gcm', k.subarray(0, 32), k.subarray(32));
  k.fill(0);
  c.setAAD(aad);
  if (encrypt) return cat(c.update(x), c.final(), c.getAuthTag());
  c.setAuthTag(x.subarray(-16));
  const plain = c.update(x.subarray(0, -16));
  try { c.final(); return plain; } catch (e) { plain.fill(0); throw e; }
}

export function connection(code) {
  const id = hash('connect', code).subarray(0, 16);
  return {id, key: kdf(code, 'connect', id, 32), measurement: program => hash('service', cat(id, program ?? Buffer.alloc(48)))};
}

// One session. It answers null to anything that is wrong, and then stays shut.
export function session(connected, encapsulate, handle) {
  const {id, key} = connected; let keys, shut = false, count = 0n;
  return async message => {
    if (shut) return null;
    try {
      if (!keys) {
        need(message.length === 1656 && message.subarray(0, 8).equals(header(5)) && timingSafeEqual(message.subarray(8, 24), id), 'hello');
        const [secret, kem] = encapsulate(message.subarray(56)), welcome = cat(header(6), id, randomBytes(32), kem);
        keys = kdf(cat(key, secret), 'service', digest(cat(message, welcome)), 64);
        return welcome;
      }
      need(message.length >= 1072 && message.length <= 65536 && (message.length - 48) % 1024 === 0, 'size');
      const prefix = cat(header(7), id, u64(count + 1n));
      need(message.subarray(0, 32).equals(prefix), 'prefix');
      const body = crypt(false, keys.subarray(0, 32), 'frame', u64(count + 1n), prefix, message.subarray(32));
      try {
        const n = body.readUInt32BE(0);
        need(body.length === Math.ceil((4 + n) / 1024) * 1024 && body.subarray(4 + n).every(x => x === 0), 'padding');
        count++;
        const json = JSON.stringify(await handle(body.subarray(4, 4 + n))), length = Buffer.byteLength(json);
        const out = cat(header(8), id, u64(count));
        const frame = Buffer.alloc(Math.ceil((4 + length) / 1024) * 1024);
        try {
          frame.writeUInt32BE(length);
          frame.write(json, 4);
          return cat(out, crypt(true, keys.subarray(32), 'frame', u64(count), out, frame));
        } finally { frame.fill(0); }
      } finally { body.fill(0); }
    } catch { shut = true; return null; }
  };
}

const FIELDS = {status: [], get: ['item'], sign: ['item', 'message'], public: ['item'], 'data-key': ['item', 'context'], decrypt: ['item', 'context', 'wrapped'], login: ['item'], end: ['item', 'name'],
  call: ['item', 'method', 'url', 'headers', 'body'], ask: ['request', 'why'], asked: ['ask']};
const PLAIN = ['name', 'method', 'url', 'headers', 'request', 'why'];
export const ACTION = {get: 3, sign: 4, public: 4, 'data-key': 6, decrypt: 5, login: 12, call: 13};
const fromURL = s => { need(typeof s === 'string' && /^[A-Za-z0-9_-]*$/.test(s), 'base64url'); const x = Buffer.from(s, 'base64url'); need(x.toString('base64url') === s, 'base64url'); return x; };

const read = bytes => check(JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(bytes)));
function check(q) {
  need(q && typeof q === 'object' && !Array.isArray(q) && Object.hasOwn(FIELDS, q.op), 'op');
  const given = Object.keys(q).filter(k => k !== 'op' && !(k === 'approval' && ACTION[q.op] && q.op !== 'public'));
  need(given.length === FIELDS[q.op].length && given.every(k => FIELDS[q.op].includes(k)), 'fields');
  const out = {op: q.op}; for (const k of given) out[k] = PLAIN.includes(k) ? q[k] : fromURL(q[k]);
  if (q.op === 'end') need(readLogin(q.name), 'name');
  if (out.item) need(out.item.length === 32, 'item');
  if (out.ask) need(out.ask.length === 32, 'ask');
  if (q.op === 'call') { Object.assign(out, checkCall(out)); out.context = cbor([out.method, out.url, out.headers, out.body]); }
  if (q.op === 'ask') {
    need(typeof q.why === 'string' && q.why === q.why.normalize('NFC') && q.why.isWellFormed() && [...q.why].length <= 200, 'why');
    need(q.request && ACTION[q.request.op] && q.request.op !== 'public' && !('approval' in q.request), 'request');
    out.request = check(q.request); out.bytes = requestBytes(out.request); need(out.bytes.length <= 8192, 'size');
  }
  need((out.message?.length ?? 0) <= 40000 && (q.op === 'call' || (out.context?.length ?? 0) <= 1024) && (!out.wrapped || out.wrapped.length === 136), 'size');
  if ('approval' in q) {
    const a = q.approval; need(a && Object.keys(a).sort().join() === 'nonce,number' && typeof a.number === 'string' && /^(0|[1-9][0-9]{0,18})$/.test(a.number), 'approval');
    out.approval = {number: a.number, nonce: fromURL(a.nonce)}; need(out.approval.nonce.length === 32, 'nonce');
  }
  return out;
}
// CBOR [op, item, context, wrapped], for a one-use approval and for a question.
// It writes text, bytes and lists. Nothing here is longer than 65,535.
const start = (major, n) => n < 24 ? [major | n] : n < 256 ? [major | 24, n] : [major | 25, n >> 8, n & 255];
const cbor = v => { if (Array.isArray(v)) return cat(start(0x80, v.length), ...v.map(cbor)); const x = Buffer.from(v); return cat(start(typeof v === 'string' ? 0x60 : 0x40, x.length), x); };
const none = Buffer.alloc(0);
export const requestBytes = q => cbor([q.op, q.item, q.op === 'sign' ? q.message : q.context ?? none, q.wrapped ?? none]);
export const approvedDigest = q => q.op === 'sign' ? digest(q.message) : hash('request', requestBytes(q));

const keyID = x => hash('key-id', x).subarray(0, 16);
const ALGORITHM = {ed25519: 'Ed25519', ec: 'ES256', rsa: 'RS256', 'ml-dsa-44': 'ML-DSA-44', 'ml-dsa-65': 'ML-DSA-65', 'ml-dsa-87': 'ML-DSA-87'};
const opened = v => createPrivateKey({key: v.value, format: 'der', type: 'pkcs8'});

// refresh() must install verified state before returning true. Only report 'offline'
// for a transport outage. Recreate on lock, restart or owner policy change.
// now() gives elapsed seconds from a trusted host clock, including sleep.
export function registerAccess({refresh, offlineGraceSeconds = 0, now = () => Date.now() / 1000}) {
  const grace = Number.isInteger(offlineGraceSeconds) && offlineGraceSeconds >= 0 &&
    offlineGraceSeconds <= 900 ? offlineGraceSeconds : 0;
  let verified, previous, pending, offline = false;
  const clock = () => {
    const t = now();
    if (!Number.isFinite(t) || t < 0 || t < previous) throw new Error('invalid host time');
    previous = t;
    return t;
  };
  async function check() {
    try {
      const start = clock();
      if (!offline && verified !== undefined && start - verified < 60) return 'current';
      const result = await refresh();
      const end = clock();
      if (result === true && end - start < 60) {
        verified = start;
        offline = false;
        return 'current';
      }
      if (result === 'offline') {
        offline = true;
        if (verified !== undefined && end - verified < grace) return 'standing';
        return null;
      }
    } catch {
      // An invalid response, clock or verification error cannot enable grace.
    }
    verified = undefined;
    return null;
  }
  return () => pending ??= check().finally(() => { pending = undefined; });
}

// The values are {state, type, label, value}: state 1 pending, 2 current, 3 previous.
export function handler({fresh = 60, ...options}) {
  need(Number.isInteger(fresh) && fresh >= 1 && fresh <= 3600, 'get cache lifetime must be 1–3600 seconds');
  return requestHandler(options, fresh);
}

const requestHandler = ({locked, register, use, end = () => null, question = () => null}, fresh) => async bytes => {
  let q; try { q = read(bytes); } catch { return {refused: 'invalid'}; }
  if (q.op === 'status') return {ok: true, locked: locked()};
  if (locked()) return {refused: 'locked'};
  const mode = await register?.();
  if (mode !== 'current' && !(mode === 'standing' && ACTION[q.op] && !q.approval))
    return {refused: 'denied'};
  if (locked()) return {refused: 'locked'};
  if (q.op === 'end') return await end(q) ?? {refused: 'denied'};
  if (q.op === 'ask' || q.op === 'asked') return await question(q) ?? {refused: 'denied'};
  // work() runs before the use is counted, so a request that can't be answered costs nothing.
  const work = ({values, revision}) => {
    const has = (type, ...states) => values.filter(v => v.type === type && states.includes(v.state));
    if (q.op === 'get') {
      const xs = values.filter(v => v.state === 2 && [1, 2, 4, 5].includes(v.type));
      return xs.length ? {ok: true, revision: String(revision), fresh, values: xs.map(v => ({label: v.label, type: v.type, value: url(v.value)}))} : null;
    }
    if (q.op === 'login' || q.op === 'call') return {ok: true}; // use() does these itself, with makeLogin() or sendCall()
    if (q.op === 'public') {
      const xs = has(6, 1, 2, 3); if (!xs.length) return null;
      return {ok: true, keys: xs.map(v => { const k = opened(v); return {key: url(keyID(v.value)), algorithm: ALGORITHM[k.asymmetricKeyType], publicKey: url(createPublicKey(k).export({format: 'der', type: 'spki'})), state: v.state}; })};
    }
    if (q.op === 'sign') {
      const [v] = has(6, 2); if (!v) return null; const k = opened(v);
      return {ok: true, key: url(keyID(v.value)), algorithm: ALGORITHM[k.asymmetricKeyType], signature: url(sign(['ec', 'rsa'].includes(k.asymmetricKeyType) ? 'sha256' : null, q.message, k))};
    }
    const aad = prefix => cat(prefix, hash('context', q.context));
    if (q.op === 'data-key') {
      const [v] = has(7, 2); if (!v) return null;
      const key = randomBytes(32), salt = randomBytes(32), prefix = cat('VLTW', [1, 0, 1, 0], q.item, keyID(v.value));
      try { return {ok: true, key: url(key), wrapped: url(cat(prefix, salt, crypt(true, v.value, 'data-key', salt, aad(prefix), key)))}; }
      finally { key.fill(0); }
    }
    const prefix = q.wrapped.subarray(0, 56), v = has(7, 2, 3).find(v => keyID(v.value).equals(prefix.subarray(40)));
    if (!v || !prefix.subarray(0, 40).equals(cat('VLTW', [1, 0, 1, 0], q.item))) return null;
    let key;
    try {
      key = crypt(false, v.value, 'data-key', q.wrapped.subarray(56, 88), aad(prefix), q.wrapped.subarray(88));
      return {ok: true, key: url(key)};
    } catch { return null; }
    finally { key?.fill(0); }
  };
  const a = await use(q, work, mode);
  return ['later', 'ask', 'unclear'].includes(a) ? {refused: a} : a ?? {refused: 'denied'};
};

// ---- Temporary logins ----
// provider is your connector for one item: list(), create({name, password, role,
// minutes, end}) and remove(name). Each throws if the provider gave no clear
// answer. Pass every value as a parameter, never as part of a command's text,
// and let remove() also end the open connections of that user.
export const loginTag = (vault, item, app) => hash('login', cat(vault, item, app)).subarray(0, 5).toString('hex');
export function readLogin(name) { const m = typeof name === 'string' && /^v_([0-9a-f]{10})_([0-9a-f]{8})_[0-9a-f]{10}$/.exec(name); return m ? {tag: m[1], end: parseInt(m[2], 16)} : null; }

// rule is {tag, role, minutes, most}. now is in seconds. Gives false if there is no room.
export async function roomFor(rule, provider, now) {
  return (await provider.list()).filter(n => { const x = readLogin(n); return x?.tag === rule.tag && x.end * 60 > now; }).length < rule.most;
}
export async function makeLogin(rule, provider, now) {
  const end = Math.floor(now / 60) + rule.minutes, name = `v_${rule.tag}_${end.toString(16).padStart(8, '0')}_${randomBytes(5).toString('hex')}`, password = randomBytes(32).toString('base64url');
  try { await provider.create({name, password, role: rule.role, minutes: rule.minutes, end}); }
  catch { try { await provider.remove(name); } catch { /* the next sweep takes it away */ } return 'later'; }
  return {ok: true, name, fresh: end * 60 - now, values: [{label: 'User name', type: 2, value: url(name)}, {label: 'Password', type: 1, value: url(password)}]};
}
// Every minute and after each start. shut holds the tags of rules that are closed.
export async function sweep(provider, shut, now) {
  for (const n of await provider.list()) { const x = readLogin(n); if (x && (x.end * 60 <= now || shut.includes(x.tag))) try { await provider.remove(n); } catch { /* again the next minute */ } }
}

// ---- Web requests ----
const METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'], FREE = ['accept', 'accept-language', 'content-type', 'idempotency-key', 'if-match', 'if-none-match', 'range'];
const NEVER = ['authorization', 'proxy-authorization', 'cookie', 'host', 'content-length', 'transfer-encoding', 'connection', 'upgrade', 'te', 'trailer', 'expect', 'forwarded', 'accept-encoding', 'user-agent', 'x-http-method', 'x-http-method-override', 'x-method-override'];
const visible = x => typeof x === 'string' && /^[\x20-\x7e]*$/.test(x), never = x => NEVER.includes(x) || x.startsWith('x-forwarded-');

// Refuses every address that could be read in two ways.
function checkCall({method, url, headers, body}) {
  need(METHODS.includes(method), 'method');
  const m = typeof url === 'string' && url.length <= 2048 && /^https:\/\/([a-z0-9-]+(?:\.[a-z0-9-]+)+)(\/(?:[A-Za-z0-9._~!$&'()*+,;=:@/-]|%[0-9A-Fa-f]{2})*)(?:\?(?:[A-Za-z0-9._~!$&'()*+,;=:@/?-]|%[0-9A-Fa-f]{2})*)?$/.exec(url);
  need(m, 'address'); const [, host, path] = m;
  need(!path.includes('//') && !path.split('/').some(s => ['.', '..'].includes(s.split(';')[0])), 'path');
  for (const [, h] of path.matchAll(/%(..)/g)) { const c = parseInt(h, 16); need(c >= 32 && c !== 127 && !/[A-Za-z0-9._~/\\%-]/.test(String.fromCharCode(c)), 'path'); }
  need(Array.isArray(headers) && headers.every((h, i) => Array.isArray(h) && h.length === 2 && typeof h[0] === 'string' && /^[a-z0-9-]+$/.test(h[0]) && !never(h[0]) && visible(h[1]) && (!i || headers[i - 1][0] < h[0])), 'headers');
  need(headers.reduce((n, [k, v]) => n + k.length + v.length, 0) <= 4096 && body.length <= 40000 && (body.length === 0 || !['GET', 'HEAD'].includes(method)), 'size');
  return {host, path};
}
// rule is {rows: [[method, host, path, way]], where, more: [names]} from the
// control box, and destinations are those of the item. Gives send, ask or null.
export function judge(rule, destinations, q) {
  if (!destinations.includes(q.host) || q.headers.some(([n]) => n === rule.where[2] || !FREE.includes(n) && !rule.more.includes(n))) return null;
  const low = p => p.toLowerCase(), bare = p => low(p).replace(/\/$/, '');
  const ways = rule.rows.filter(([m, h, p, way]) => m === q.method && h === q.host && (q.path === p || p.endsWith('/') && q.path.startsWith(p) ||
    way === 2 && (bare(q.path) === bare(p) || p.endsWith('/') && low(q.path).startsWith(low(p))))).map(r => r[3]);
  return !ways.length ? null : ways.includes(2) ? 'ask' : 'send';
}
// The header with the secret. values are those of the item, as above.
export function secretHeader(where, values) {
  const of = label => values.find(v => v.state === 2 && v.label === label), v = of(where[0] === 1 ? where[1] : where[2]), secret = v?.value.toString('latin1');
  need(v && [1, 5].includes(v.type) && /^[\x21-\x7e]{8,4096}$/.test(secret), 'secret');
  if (where[0] === 1) return {name: where[2], value: where[3] + secret, secret};
  const user = of(where[1])?.value.toString('latin1'); need(visible(user) && !user.includes(':'), 'user name');
  return {name: 'authorization', value: 'Basic ' + Buffer.from(user + ':' + secret).toString('base64'), secret};
}
// Finds the secret in every form that the format lists.
const NAMED = {'&': 'amp', '<': 'lt', '>': 'gt', '"': 'quot', "'": 'apos'};
function finder({secret, value}) {
  const any = s => s.replace(/[a-f]/g, y => `[${y}${y.toUpperCase()}]`);
  const loose = x => [...x].map(c => {
    const n = c.charCodeAt(0), h = any(n.toString(16).padStart(2, '0')), plain = /[A-Za-z0-9]/.test(c), lit = plain ? c : '\\' + c;
    return `(?:${lit}|%${h}|\\\\u00${h}|&#0*${n};|&#[xX]0*${h};${plain ? '' : '|\\\\' + lit}${NAMED[c] ? `|&${NAMED[c]};` : ''})`;
  }).join('');
  const forms = [secret, value].flatMap(x => {
    const raw = Buffer.from(x, 'latin1'), out = [x, raw.toString('hex'), raw.toString('hex').toUpperCase()];
    for (let s = 0; s < 3; s++) { const t = cat(Buffer.alloc(s), raw).toString('base64').slice(Math.ceil(s * 8 / 6), Math.floor((s + raw.length) * 8 / 6)); out.push(t, t.replaceAll('+', '-').replaceAll('/', '_')); }
    return out;
  });
  return new RegExp([...new Set(forms)].sort((a, b) => b.length - a.length).map(loose).join('|'), 'g');
}
// answer is {status, headers: [[name, value]], body}. Clean first, shorten afterwards.
export function cleanAnswer(answer, login) {
  const find = finder(login); let removed = 0;
  const clean = x => x.replace(find, () => { removed++; return '[removed]'; });
  let headers = answer.headers.filter(([n]) => n !== 'set-cookie').map(([n, v]) => [clean(n), clean(v)]), body = clean(answer.body.toString('latin1')), cut = false;
  if (body.search(find) >= 0 || headers.some(h => h.some(x => x.search(find) >= 0))) { headers = []; body = ''; cut = true; }
  if (answer.headers.some(([n, v]) => n === 'content-encoding' && v.toLowerCase() !== 'identity')) { body = ''; cut = true; }
  let room = 8192; headers = headers.filter(([n, v]) => { room -= n.length + v.length; if (room < 0) cut = true; return room >= 0; });
  if (body.length > 40000) { body = body.slice(0, 40000); cut = true; }
  return {ok: true, status: answer.status, headers, body: url(Buffer.from(body, 'latin1')), cut, removed};
}
// Sends one request on a connection of its own. It is written by hand because
// ready-made web clients follow redirects, try again, reuse connections or add
// headers. where can hold address, port and ca, for a test only.
export function sendCall(q, login, where = {}, seconds = 60) {
  return new Promise(done => {
    let sent = false, over = false; const parts = []; let size = 0;
    const end = x => { if (!over) { over = true; clearTimeout(timer); socket.destroy(); done(x); } }, fail = () => end(sent ? 'unclear' : 'later');
    const timer = setTimeout(fail, seconds * 1000);
    const socket = tls({host: where.address ?? q.host, port: where.port ?? 443, servername: q.host, ca: where.ca, ALPNProtocols: ['http/1.1'], minVersion: 'TLSv1.2'}, () => {
      if (!socket.authorized) return fail();
      sent = true;
      const head = [`${q.method} ${q.url.slice(8 + q.host.length)} HTTP/1.1`, `host: ${q.host}`, `${login.name}: ${login.value}`, ...q.headers.map(([n, v]) => `${n}: ${v}`),
        ...['GET', 'HEAD'].includes(q.method) ? [] : [`content-length: ${q.body.length}`], 'accept-encoding: identity', 'user-agent: ds-vault-host', 'connection: close'];
      socket.write(cat(head.join('\r\n') + '\r\n\r\n', q.body));
    });
    const take = ended => { try { const a = readAnswer(Buffer.concat(parts), q.method, ended); if (a) end(cleanAnswer(a, login)); else if (ended) fail(); } catch { fail(); } };
    socket.on('data', x => { parts.push(x); size += x.length; if (size > 10_000_000) fail(); else take(false); });
    socket.on('end', () => take(true)); socket.on('error', fail); socket.on('close', fail);
  });
}
// HTTP/1.1, only as much as an answer needs. Gives null while something is missing.
function readAnswer(x, method, ended) {
  for (;;) {
    const cut = x.indexOf('\r\n\r\n'); need(cut >= 0 || x.length < 65536, 'headers'); if (cut < 0) return null;
    const [first, ...lines] = x.subarray(0, cut).toString('latin1').split('\r\n'), m = /^HTTP\/1\.[01] ([1-5][0-9]{2})(?: |$)/.exec(first); need(m, 'status');
    const status = Number(m[1]), headers = lines.map(l => { const h = /^([!#$%&'*+.^_`|~0-9A-Za-z-]+):[ \t]*(.*?)[ \t]*$/.exec(l); need(h, 'header'); return [h[1].toLowerCase(), h[2]]; });
    x = x.subarray(cut + 4); if (status < 200) { need(status !== 101, 'upgrade'); continue; }
    const all = n => headers.filter(h => h[0] === n).map(h => h[1]), coding = all('transfer-encoding'), lengths = new Set(all('content-length'));
    if (method === 'HEAD' || status === 204 || status === 304) return {status, headers, body: none};
    if (coding.length) {
      need(coding.length === 1 && coding[0].toLowerCase() === 'chunked' && !lengths.size, 'coding'); const out = [];
      for (let at = 0;;) {
        const e = x.indexOf('\r\n', at); if (e < 0) return null; const h = /^([0-9A-Fa-f]{1,7})(?:;.*)?$/.exec(x.subarray(at, e).toString('latin1')); need(h, 'chunk'); const n = parseInt(h[1], 16);
        if (!n) return x.indexOf('\r\n\r\n', e) === e || x.subarray(e).includes('\r\n\r\n') ? {status, headers, body: Buffer.concat(out)} : null;
        if (x.length < e + 4 + n) return null; need(x.subarray(e + 2 + n, e + 4 + n).equals(Buffer.from('\r\n')), 'chunk'); out.push(x.subarray(e + 2, e + 2 + n)); at = e + 4 + n;
      }
    }
    if (lengths.size) { need(lengths.size === 1 && /^[0-9]{1,8}$/.test([...lengths][0]), 'length'); const n = Number([...lengths][0]); return x.length < n ? null : {status, headers, body: x.subarray(0, n)}; }
    return ended ? {status, headers, body: x} : null;
  }
}

// ---- Asking a person ----
// open holds the open requests of the vault as {id, app, bytes, ends}, with ends
// in minutes. recent is how often this application asked in the last hour.
// Gives the ID of the same question, 'later', or undefined for a new one.
export function sameQuestion(open, app, bytes, now, recent) {
  const mine = open.filter(x => x.app.equals(app) && x.ends > now), same = mine.find(x => x.bytes.equals(bytes));
  return same ? same.id : mine.length >= 5 || open.length >= 50 || recent >= 20 ? 'later' : undefined;
}
