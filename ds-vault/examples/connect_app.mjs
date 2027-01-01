// An example of the app's side of format/connect.md, with made-up logins given
// in the request. It passes scripts/test-connect.mjs. A real app reads its own
// vault, asks a real person in its own window, and draws its nonce itself.
import {createHmac, createCipheriv, createDecipheriv, createHash, createPrivateKey, createPublicKey, generateKeyPairSync, hkdfSync, randomBytes, sign, timingSafeEqual} from 'node:crypto';
import {readFileSync} from 'node:fs';

const D = 'vaults/cloud/1/', cat = (...x) => Buffer.concat(x.map(v => typeof v === 'string' ? Buffer.from(v) : Buffer.from(v)));
const u32 = n => { const x = Buffer.alloc(4); x.writeUInt32BE(n); return x; }, u64 = n => { const x = Buffer.alloc(8); x.writeBigUInt64BE(BigInt(n)); return x; };
const sha = (name, x) => createHash(name).update(x).digest(), un = s => Buffer.from(s, 'base64');
const kdf = (key, label, context, n) => Buffer.from(hkdfSync('sha384', key, Buffer.alloc(0), cat(D, label, [0], context), n));
const need = (ok, why) => { if (!ok) throw new Error(why); };
const header = kind => cat('VLTC', [1, kind, 1, 0]);

function readCode(text) {
  const s = text.toUpperCase().replace(/[\s-]/g, '').replace(/O/g, '0').replace(/[IL]/g, '1');
  need(/^[0-9A-HJKMNP-TV-Z]{32}$/.test(s), 'code');
  let n = 0n;
  for (const c of s) n = n * 32n + BigInt('0123456789ABCDEFGHJKMNPQRSTVWXYZ'.indexOf(c));
  return Buffer.from(n.toString(16).padStart(40, '0'), 'hex');
}

function crypt(seal, key, count, prefix, x) {
  const salt = u64(count), k = kdf(key, 'frame', sha('sha384', cat(u32(8), salt, prefix)), 44);
  const c = (seal ? createCipheriv : createDecipheriv)('aes-256-gcm', k.subarray(0, 32), k.subarray(32));
  c.setAAD(prefix);
  if (seal) return cat(c.update(x), c.final(), c.getAuthTag());
  c.setAuthTag(x.subarray(-16));
  return cat(c.update(x.subarray(0, -16)), c.final());
}

// ask(question) shows the app's own window. It returns the item that the
// person picked, true for a save, or nothing if they refuse.
export function session(code, nonce, vault, ask) {
  const secret = readCode(code), id = sha('sha384', cat(D, 'connect', [0], secret)).subarray(0, 16), key = kdf(secret, 'connect', id, 32);
  let keys, closed = false, count = 0n;
  const reply = body => {
    const prefix = cat(header(4), id, u64(count)), json = Buffer.from(JSON.stringify(body)), n = Math.ceil((4 + json.length) / 1024) * 1024;
    return cat(prefix, crypt(true, keys.subarray(32), count, prefix, cat(u32(json.length), json, Buffer.alloc(n - 4 - json.length))));
  };
  return message => {
    if (closed) return null;
    try {
      if (!keys) {
        need(message.length === 56 && message.subarray(0, 8).equals(header(1)) && timingSafeEqual(message.subarray(8, 24), id), 'hello');
        keys = kdf(key, 'session', cat(id, message.subarray(24), nonce), 64);
        return cat(header(2), id, nonce);
      }
      need(message.length >= 32 + 1024 + 16 && message.length <= 65536 && (message.length - 48) % 1024 === 0, 'size');
      const prefix = cat(header(3), id, u64(count + 1n));
      need(message.subarray(0, 32).equals(prefix), 'prefix');
      const body = crypt(false, keys.subarray(0, 32), count + 1n, prefix, message.subarray(32)), n = body.readUInt32BE(0);
      need(n <= body.length - 4 && body.length === Math.ceil((4 + n) / 1024) * 1024 && body.subarray(4 + n).every(x => x === 0), 'padding');
      count++;
      return reply(handle(body.subarray(4, 4 + n), vault, ask));
    } catch { closed = true; return null; }
  };
}

const FIELDS = {
  status: {}, fill: {origin: 'string', top: 'string'}, code: {origin: 'string', top: 'string'}, save: {origin: 'string', top: 'string', username: 'string', password: 'string'},
  passkey: {origin: 'string', top: 'string', site: 'string', challenge: 'string', allow: 'object', verify: 'boolean'},
  'new-passkey': {origin: 'string', top: 'string', site: 'string', challenge: 'string', userHandle: 'string', userName: 'string', displayName: 'string', types: 'object', exclude: 'object', verify: 'boolean'},
  payment: {origin: 'string', top: 'string', site: 'string', challenge: 'string', allow: 'object', total: 'object', instrument: 'object'},
  details: {origin: 'string', top: 'string', kind: 'string'},
};
const OPTIONAL = {passkey: {credBlob: 'boolean', largeBlob: 'object'}, 'new-passkey': {credBlob: 'string', payments: 'boolean'}, payment: {payeeName: 'string', payeeOrigin: 'string'}};
const only = (x, must, may = []) => need(x && !Array.isArray(x) && must.every(k => Object.hasOwn(x, k)) && Object.keys(x).every(k => must.includes(k) || may.includes(k)), 'fields');
const words = s => need(typeof s === 'string' && [...s].length >= 1 && [...s].length <= 256 && s.isWellFormed() && !/[\p{Cc}\p{Bidi_Control}\u2028\u2029]/u.test(s), 'text');
// One CBOR byte string or text, up to 65,535 bytes.
const cbor = (major, x) => { const v = Buffer.from(x), n = v.length; return cat(n < 24 ? [major | n] : n < 256 ? [major | 24, n] : [major | 25, n >> 8, n & 255], v); };
const HOST = /^https:\/\/((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z](?:[a-z0-9-]*[a-z0-9])?)(:[1-9][0-9]{0,4})?$/;
const fromURL = s => { need(/^[A-Za-z0-9_-]+$/.test(s), 'base64url'); const x = Buffer.from(s, 'base64url'); need(x.toString('base64url') === s, 'base64url'); return x; };

// The value is CBOR [algorithm, digits, period, key]. See "One-time codes" in the format.
function oneTimeCode(x, seconds) {
  const period = x[3] === 0x18 ? x[4] : x[3], at = x[3] === 0x18 ? 5 : 4, start = at + (x[at] === 0x58 ? 2 : 1), key = x.subarray(start);
  need(x[0] === 0x84 && [1, 2, 3].includes(x[1]) && x[2] >= 6 && x[2] <= 8 && period >= 15 && period <= 120 && key.length === (x[at] === 0x58 ? x[at + 1] : x[at] - 0x40) && key.length >= 10, 'one-time code');
  const h = createHmac([, 'sha1', 'sha256', 'sha512'][x[1]], key).update(u64(Math.floor(seconds / period))).digest();
  return String((h.readUInt32BE(h[h.length - 1] & 15) & 0x7fffffff) % 10 ** x[2]).padStart(x[2], '0');
}

function handle(bytes, vault, ask) {
  let q, host;
  try {
    q = JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(bytes));
    need(q && typeof q === 'object' && !Array.isArray(q) && Object.hasOwn(FIELDS, q.op), 'op');
    const fields = FIELDS[q.op], given = Object.keys(q).filter(k => k !== 'op');
    need(Object.keys(fields).every(k => given.includes(k)) && given.every(k => typeof q[k] === ({...fields, ...OPTIONAL[q.op]})[k]), 'fields');
    if (q.op !== 'status') {
      const m = HOST.exec(q.origin);
      need(m && new URL(q.origin).origin === q.origin && (!m[2] || ['passkey', 'new-passkey', 'payment'].includes(q.op)) && q.top === q.origin, 'address');
      host = m[1];
    }
    if (q.op === 'passkey') {
      need(Array.isArray(q.allow) && q.allow.every(x => typeof x === 'string'), 'allow');
      q.allow = q.allow.map(x => fromURL(x).toString('base64url'));
      need(fromURL(q.challenge).length >= 16, 'challenge');
      need(host === q.site || host.endsWith('.' + q.site), 'site');
    }
    if (q.op === 'passkey') {
      if (Object.hasOwn(q, 'credBlob')) need(q.credBlob === true, 'credBlob');
      if (Object.hasOwn(q, 'largeBlob')) {
        const b = q.largeBlob, write = b && Object.hasOwn(b, 'write'); only(b, [write ? 'write' : 'read']);
        if (write) { need(q.allow.length === 1 && typeof b.write === 'string', 'write'); if (b.write) fromURL(b.write); } else need(b.read === true, 'read');
      }
    }
    if (q.op === 'new-passkey') {
      need([q.types, q.exclude].every(x => Array.isArray(x) && x.every(y => typeof y === 'string')) && q.types.length > 0, 'lists');
      q.exclude = q.exclude.map(x => fromURL(x).toString('base64url'));
      need(fromURL(q.challenge).length >= 16 && fromURL(q.userHandle).length <= 64, 'challenge or user');
      need(HOST.test('https://' + q.site) && !q.site.includes(':') && (host === q.site || host.endsWith('.' + q.site)), 'site');
      if (q.credBlob) fromURL(q.credBlob);
      if (Object.hasOwn(q, 'payments')) need(q.payments === true && q.verify, 'payments');
    }
    if (q.op === 'payment') {
      need(Array.isArray(q.allow) && q.allow.length > 0 && q.allow.every(x => typeof x === 'string'), 'allow'); q.allow = q.allow.map(x => fromURL(x).toString('base64url'));
      need(fromURL(q.challenge).length >= 16 && HOST.test('https://' + q.site) && !q.site.includes(':'), 'challenge or site');
      need(Object.hasOwn(q, 'payeeName') || Object.hasOwn(q, 'payeeOrigin'), 'payee'); if (Object.hasOwn(q, 'payeeName')) words(q.payeeName);
      if (Object.hasOwn(q, 'payeeOrigin')) need(HOST.test(q.payeeOrigin) && new URL(q.payeeOrigin).origin === q.payeeOrigin, 'payee');
      only(q.total, ['currency', 'value']); only(q.instrument, ['displayName'], ['details']); Object.values(q.instrument).forEach(words);
      need(typeof q.total.currency === 'string' && /^[A-Z]{3}$/.test(q.total.currency) && typeof q.total.value === 'string' && /^[0-9]{1,12}(\.[0-9]{1,8})?$/.test(q.total.value), 'amount');
    }
    if (q.op === 'details') need(['card', 'address'].includes(q.kind), 'kind');
    if (q.op === 'save') need(q.password.length > 0, 'password');
  } catch { return {refused: 'invalid'}; }
  if (q.op === 'status') return {ok: true, locked: vault.locked};
  if (vault.locked) return {refused: 'locked'};

  if (q.op === 'save') {
    if (ask({op: 'save', origin: q.origin}) !== true) return {refused: 'denied'};
    vault.save({host, username: q.username, password: q.password});
    return {ok: true};
  }
  if (q.op === 'new-passkey') return newPasskey(q, vault, ask);
  if (q.op === 'details') {
    const found = vault.details.filter(x => x.kind === q.kind && (!x.destinations.length || x.destinations.includes(host)));
    const picked = ask({op: q.op, origin: q.origin, kind: q.kind, items: found.map(x => x.name)}), item = found.find(x => x.id === picked);
    if (!item) return {refused: 'denied'};
    const {pin, ...fields} = item.fields; // a PIN never leaves the app
    return {ok: true, fields};
  }
  const found = q.op === 'fill' || q.op === 'code' ? vault.logins.filter(x => x.destinations.includes(host) && (q.op === 'fill' || x.code))
    : vault.passkeys.filter(p => p.site === q.site && (q.op !== 'payment' || p.payments) && (!q.allow.length || q.allow.includes(un(p.credential).toString('base64url'))));
  // The window opens even when nothing matches, so the answer gives nothing away.
  // For a payment, the window shows everything that will be signed.
  const pay = q.op === 'payment' ? {payeeName: q.payeeName, payeeOrigin: q.payeeOrigin, ...q.total, account: q.instrument.displayName, details: q.instrument.details} : {};
  const write = q.largeBlob?.write === undefined ? null : Buffer.from(q.largeBlob.write, 'base64url');
  const picked = ask({op: q.op, origin: q.origin, items: found.map(x => x.name), ...pay, ...write ? {stores: write.length} : {}}), item = found.find(x => x.id === picked);
  if (!item) return {refused: 'denied'};
  if (q.op === 'fill') return {ok: true, username: item.username, password: item.password};
  if (q.op === 'code') return {ok: true, code: oneTimeCode(un(item.code), vault.now)};

  const {origin, challenge} = q;
  const client = Buffer.from(JSON.stringify(q.op === 'payment'
    ? {type: 'payment.get', challenge, origin, crossOrigin: false, payment: {rpId: q.site, topOrigin: origin, payeeName: q.payeeName, payeeOrigin: q.payeeOrigin, total: {currency: q.total.currency, value: q.total.value}, instrument: {displayName: q.instrument.displayName, details: q.instrument.details, icon: ''}}}
    : {type: 'webauthn.get', challenge, origin, crossOrigin: false}));
  const small = q.credBlob ? cat([0xa1], cbor(0x60, 'credBlob'), cbor(0x40, un(item.credBlob ?? ''))) : [];
  const data = cat(sha('sha256', q.site), [1 | 8 | 16 | (q.verify || q.op === 'payment' ? 4 : 0) | (q.credBlob ? 128 : 0)], u32(0), small);
  const key = createPrivateKey({key: un(item.privateKey), format: 'der', type: 'pkcs8'}), out = x => Buffer.from(x).toString('base64url');
  const signature = sign(key.asymmetricKeyType === 'ec' || key.asymmetricKeyType === 'rsa' ? 'sha256' : null, cat(data, sha('sha256', client)), key);
  return {ok: true, credential: out(un(item.credential)), authenticatorData: out(data), clientData: out(client), signature: out(signature), userHandle: out(un(item.userHandle)), ...q.largeBlob ? {largeBlob: large(item, write, vault)} : {}};
}

// The website's large data: read it, or replace it. "Written" only after the save.
function large(item, write, vault) {
  if (!write) return item.largeBlob === undefined ? {} : {blob: un(item.largeBlob).toString('base64url')};
  if (write.length > 32768 || !vault.change({credential: item.credential, largeBlob: write.toString('base64')})) return {written: false};
  item.largeBlob = write.toString('base64');
  return {written: true};
}

function newPasskey(q, vault, ask) {
  const known = vault.passkeys.some(p => p.site === q.site && q.exclude.includes(un(p.credential).toString('base64url')));
  const type = q.types.find(t => ['ES256', 'Ed25519'].includes(t));
  const yes = ask({op: q.op, origin: q.origin, site: q.site, userName: q.userName, known, payments: q.payments === true});
  if (yes !== true || known || !type) return {refused: 'denied'};
  const key = type === 'ES256' ? generateKeyPairSync('ec', {namedCurve: 'P-256'}) : generateKeyPairSync('ed25519'), id = randomBytes(32), out = x => Buffer.from(x).toString('base64url');
  const jwk = createPublicKey(key.privateKey).export({format: 'jwk'}), x = cbor(0x40, Buffer.from(jwk.x, 'base64url'));
  const cose = type === 'ES256' ? cat([0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21], x, [0x22], cbor(0x40, Buffer.from(jwk.y, 'base64url'))) : cat([0xa4, 1, 1, 3, 0x27, 0x20, 6, 0x21], x);
  const asked = q.credBlob !== undefined, small = Buffer.from(q.credBlob ?? '', 'base64url'), fits = small.length >= 1 && small.length <= 1024, b64 = v => Buffer.from(v).toString('base64');
  // A real app also stores two equal PRF seeds, as the format says.
  const item = {credential: b64(id), site: q.site, userHandle: b64(Buffer.from(q.userHandle, 'base64url')), userName: q.userName, displayName: q.displayName, ...fits ? {credBlob: b64(small)} : {}, ...q.payments ? {payments: true} : {}};
  if (!vault.change({new: true, ...item})) return {refused: 'denied'}; // save first, then answer
  vault.passkeys.push({...item, id: b64(id), name: q.site, privateKey: b64(key.privateKey.export({format: 'der', type: 'pkcs8'}))});
  const client = Buffer.from(JSON.stringify({type: 'webauthn.create', challenge: q.challenge, origin: q.origin, crossOrigin: false}));
  const data = cat(sha('sha256', q.site), [1 | 8 | 16 | 64 | (q.verify ? 4 : 0) | (asked ? 128 : 0)], u32(0), Buffer.alloc(16), [0, 32], id, cose, asked ? cat([0xa1], cbor(0x60, 'credBlob'), [fits ? 0xf5 : 0xf4]) : []);
  return {ok: true, credential: out(id), clientData: out(client), attestation: out(cat([0xa3], cbor(0x60, 'fmt'), cbor(0x60, 'none'), cbor(0x60, 'attStmt'), [0xa0], cbor(0x60, 'authData'), cbor(0x40, data)))};
}

// The adapter for scripts/test-connect.mjs.
if (process.argv[1] && import.meta.url.endsWith('/' + process.argv[1].split('/').at(-1))) {
  const q = JSON.parse(readFileSync(0, 'utf8')), saved = [], changed = [], person = [...q.person], asked = [];
  const answer = session(q.code, un(q.nonce), {locked: q.locked, now: Number(q.now), logins: q.logins, passkeys: q.passkeys, details: q.details ?? [], save: x => saved.push(x), change: x => !q.failSave && changed.push(x) > 0}, question => { asked.push(question); return person.shift(); });
  const messages = q.messages.map(m => answer(un(m))?.toString('base64') ?? null);
  process.stdout.write(JSON.stringify({messages, saved, changed, asked}));
}
