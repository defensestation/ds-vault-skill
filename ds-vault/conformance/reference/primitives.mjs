// Reference verifier for synthetic test data. Uses Node and OpenSSL 3.5+.
import {createHash, hkdfSync, createDecipheriv, createPrivateKey, createPublicKey, diffieHellman} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';

const OPENSSL = process.env.OPENSSL ?? 'openssl';
const dir = mkdtempSync(join(tmpdir(), 'vaults-format-'));
process.on('exit', () => rmSync(dir, {recursive: true, force: true}));

const D = 'vaults/cloud/1/';
const un = s => Buffer.from(s, 'base64');
const cat = (...x) => Buffer.concat(x.map(v => typeof v === 'string' ? Buffer.from(v) : Buffer.from(v)));
const u32 = n => { const x = Buffer.alloc(4); x.writeUInt32BE(n); return x; };
const u64 = n => { const x = Buffer.alloc(8); x.writeBigUInt64BE(BigInt(n)); return x; };
const same = (a, b) => Buffer.compare(a, b) === 0;
const zero = n => Buffer.alloc(n);
const need = (ok, why) => { if (!ok) throw new Error(why); };
const digest = x => createHash('sha384').update(x).digest();
const info = (label, x) => cat(D, label, [0], x);
const hash = (label, x) => digest(info(label, x));
const kdf = (key, label, context, n) => Buffer.from(hkdfSync('sha384', key, Buffer.alloc(0), info(label, context), n));

function unseal(key, label, salt, aad, sealed) {
  need(sealed.length >= 16, 'too short');
  const k = kdf(key, label, digest(cat(u32(salt.length), salt, aad)), 44);
  const d = createDecipheriv('aes-256-gcm', k.subarray(0, 32), k.subarray(32), {authTagLength: 16});
  d.setAAD(aad);
  d.setAuthTag(sealed.subarray(-16));
  const text = d.update(sealed.subarray(0, -16));
  // The wording of this error differs between Node and OpenSSL builds, and callers depend on it.
  try { d.final(); } catch { throw new Error('Unable to authenticate data'); }
  return text;
}

// Strict CBOR. Keep small field numbers convenient and preserve large extension keys exactly.
function parse(x) {
  let at = 0;
  const take = n => { need(at + n <= x.length, 'CBOR ends early'); at += n; return x.subarray(at - n, at); };
  const value = depth => {
    need(depth <= 8, 'too deep');
    const first = take(1)[0], major = first >> 5, low = first & 31;
    if (first === 0xf4) return false;
    if (first === 0xf5) return true;
    need([0, 2, 3, 4, 5].includes(major) && low < 28, 'CBOR type');
    let n = BigInt(low);
    if (low >= 24) {
      const size = 1 << (low - 24);
      n = BigInt('0x' + take(size).toString('hex'));
      need(n >= [24n, 1n << 8n, 1n << 16n, 1n << 32n][low - 24], 'not shortest form');
    }
    if (major === 0) return n;
    need(n <= BigInt(x.length), 'length');
    const count = Number(n);
    if (major === 2) return Buffer.from(take(count));
    if (major === 3) {
      const t = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true}).decode(take(count));
      need(t === t.normalize('NFC'), 'text form');
      return t;
    }
    if (major === 4) return Array.from({length: count}, () => value(depth + 1));
    const map = new Map();
    let last = -1n;
    for (let i = 0; i < count; i++) {
      const k = value(depth + 1);
      need(typeof k === 'bigint' && k > last, 'map key order');
      last = k;
      map.set(k <= Number.MAX_SAFE_INTEGER ? Number(k) : k, value(depth + 1));
    }
    return map;
  };
  const out = value(1);
  need(at === x.length, 'trailing bytes');
  return out;
}
const bytes = n => v => Buffer.isBuffer(v) && (n === undefined || v.length === n);
const num = v => typeof v === 'bigint', text = v => typeof v === 'string', list = v => Array.isArray(v);
const link = v => list(v) && v.length === 2 && bytes(48)(v[0]) && num(v[1]) && v[1] > 0n;
const map = v => v instanceof Map, bool = v => typeof v === 'boolean';

// fields maps a key to [check, optional].
function shape(v, fields, name) {
  need(map(v), name + ' is not a map');
  for (const [k, x] of v) {
    if (k >= 64) continue;
    need(fields[k], `${name}: unknown key ${k}`);
    need(fields[k][0](x), `${name}: bad field ${k}`);
  }
  for (const k in fields) need(v.has(+k) || fields[k][1], `${name}: missing field ${k}`);
  return v;
}
const req = f => [f, false], opt = f => [f, true];
function ordered(xs, key, name) {
  for (let i = 1; i < xs.length; i++) need(Buffer.compare(key(xs[i - 1]), key(xs[i])) < 0, name + ' not sorted');
  return xs;
}
const byID = x => x.get(1);

const KIND = {cover: 1, book: 2, item: 3, control: 4, folders: 5, activity: 6, entry: 7, piece: 8, sharing: 9};
const header = kind => cat('VLTB', [1, kind, 1, 0]);
const context = (kind, vault, object, version) => cat(header(kind), vault, object, u64(version));
function sizeOK(kind, n) {
  if (kind === KIND.item) return [4096, 16384, 65536].includes(n);
  if (kind === KIND.activity) return n === 16384;
  if (kind === KIND.piece) return [16384, 65536, 262144, 1048576].includes(n);
  if (kind === KIND.entry) return [32768, 65536, 131072, 262144, 524288, 1048576].includes(n);
  for (let s = kind === KIND.book ? 65536 : 16384; s <= 1 << 24; s *= 2) if (s === n) return true;
  return false;
}
function unpad(padded) {
  const n = padded.readUInt32BE(0);
  need(n <= padded.length - 4, 'length exceeds the box');
  need(padded.subarray(4 + n).every(x => x === 0), 'padding');
  return padded.subarray(4, 4 + n);
}
const body = padded => parse(unpad(padded));
const openBox = (...x) => parse(openRaw(...x));
function openRaw(kind, key, vault, object, version, x) {
  need(sizeOK(kind, x.length), 'size');
  need(same(x.subarray(0, 8), header(kind)), 'header');
  const salt = x.subarray(8, 40), ctx = context(kind, vault, object, version);
  return unpad(unseal(key, 'box', salt, ctx, x.subarray(40)));
}

const every = f => v => list(v) && v.every(f), within = (a, b) => v => num(v) && v >= BigInt(a) && v <= BigInt(b);

// OpenSSL helpers.
let files = 0;
const tmp = x => { const p = join(dir, String(files++)); if (x) writeFileSync(p, x, {mode: 0o600}); return p; };
const ssl = (...args) => execFileSync(OPENSSL, args, {stdio: ['ignore', 'pipe', 'pipe']});
const der = (tag, x) => cat([tag], x.length < 128 ? [x.length] : [0x82, x.length >> 8, x.length & 255], x);
const mldsa87 = Buffer.from('300b0609608648016503040313', 'hex');
function verify(key, purpose, message, signature) {
  need(key.length === 2592 && signature.length === 4627, 'signature size');
  const pub = tmp(der(0x30, cat(mldsa87, der(0x03, cat([0], key)))));
  try {
    ssl('pkeyutl', '-verify', '-pubin', '-keyform', 'DER', '-inkey', pub, '-rawin', '-in', tmp(message),
      '-sigfile', tmp(signature), '-pkeyopt', 'context-string:' + D + purpose);
  } catch { throw new Error('signature'); }
}
// A KEM key and a KEM message each hold an ML-KEM part and an X25519 part.
const x25519Private = Buffer.from('302e020100300506032b656e04220420', 'hex'), x25519Public = Buffer.from('302a300506032b656e032100', 'hex');
function decapsulate(seed, kem) {
  need(seed.length === 96 && kem.length === 1600, 'KEM size');
  const key = tmp(), out = tmp();
  ssl('genpkey', '-algorithm', 'ML-KEM-1024', '-pkeyopt', 'hexseed:' + seed.subarray(0, 64).toString('hex'), '-out', key);
  ssl('pkeyutl', '-decap', '-inkey', key, '-in', tmp(kem.subarray(0, 1568)), '-secret', out);
  const mine = createPrivateKey({key: cat(x25519Private, seed.subarray(64)), format: 'der', type: 'pkcs8'});
  const once = createPublicKey({key: cat(x25519Public, kem.subarray(1568)), format: 'der', type: 'spki'});
  let second;
  try { second = diffieHellman({privateKey: mine, publicKey: once}); } catch { throw new Error('X25519 result is zero'); }
  need(second.some(x => x !== 0), 'X25519 result is zero');
  const own = cat(ssl('pkey', '-in', key, '-pubout', '-outform', 'DER').subarray(-1568),
    createPublicKey(mine).export({format: 'der', type: 'spki'}).subarray(-32));
  return kdf(cat(readFileSync(out), second), 'hybrid', digest(cat(kem, own)), 32);
}
const argon2id = (password, salt, m, t, p) => ssl('kdf', '-binary', '-keylen', '32', '-kdfopt', 'hexpass:' + Buffer.from(password.normalize('NFC')).toString('hex'),
  '-kdfopt', 'hexsalt:' + salt.toString('hex'), '-kdfopt', 'memcost:' + m, '-kdfopt', 'iter:' + t, '-kdfopt', 'lanes:' + p, 'ARGON2ID');

// Deterministic CBOR writer, used to compare records byte for byte.
function encode(v) {
  const head = (major, n) => {
    need(typeof n === 'bigint' || Number.isSafeInteger(n), 'inexact integer');
    n = BigInt(n);
    need(n >= 0n && n < 1n << 64n, 'unsigned integer out of range');
    if (n < 24n) return Buffer.from([major << 5 | Number(n)]);
    const i = [1n << 8n, 1n << 16n, 1n << 32n, 1n << 64n].findIndex(x => n < x), x = Buffer.alloc(1 + (1 << i));
    x[0] = major << 5 | 24 + i;
    for (let k = x.length - 1; k > 0; k--, n >>= 8n) x[k] = Number(n & 255n);
    return x;
  };
  if (typeof v === 'boolean') return Buffer.from([v ? 0xf5 : 0xf4]);
  if (typeof v === 'bigint') return head(0, v);
  if (Buffer.isBuffer(v)) return cat(head(2, v.length), v);
  if (typeof v === 'string') return cat(head(3, Buffer.byteLength(v)), v);
  if (Array.isArray(v)) return cat(head(4, v.length), ...v.map(encode));
  const pairs = [...v].sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0);
  need(pairs.every(([k], i) => !i || pairs[i - 1][0] < k), 'map key order');
  return cat(head(5, v.size), ...pairs.flatMap(([k, x]) => [head(0, k), encode(x)]));
}
const listed = (xs, id) => xs.some(x => same(x, id));
const sortBytes = xs => [...xs].sort(Buffer.compare);
const keyDigest = key => hash('approver', key);
const deviceID = (spk, kpk) => hash('device', cat(spk, kpk)).subarray(0, 32);

export {every, within, OPENSSL, dir, D, un, cat, u32, u64, same, zero, need, digest, info, hash, kdf, unseal, parse, bytes, num, text, list, link, map, bool, shape, req, opt, ordered, byID, KIND, header, context, sizeOK, unpad, body, openBox, openRaw, files, tmp, ssl, der, mldsa87, verify, x25519Private, x25519Public, decapsulate, argon2id, encode, listed, sortBytes, keyDigest, deviceID};
