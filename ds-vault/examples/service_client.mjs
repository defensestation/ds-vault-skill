// The service's side of format/services.md: a program that asks a host for
// passwords, signatures, data keys and web requests. It holds one connection
// key and never opens the vault. See references/agents.md.
import {connect} from 'node:net';
import {sealValues, openValues} from './service_cache.mjs';
import * as crypto from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {mkdtempSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';

const {createCipheriv, createDecipheriv, createHash, createPrivateKey, createPublicKey, diffieHellman, generateKeyPairSync, hkdfSync, randomBytes, timingSafeEqual} = crypto;
const D = 'vaults/cloud/1/', cat = (...x) => Buffer.concat(x.map(v => Buffer.from(v))), need = (ok, why) => { if (!ok) throw new Error(why); };
const u32 = n => { const x = Buffer.alloc(4); x.writeUInt32BE(n); return x; }, u64 = n => { const x = Buffer.alloc(8); x.writeBigUInt64BE(BigInt(n)); return x; };
const digest = x => createHash('sha384').update(x).digest(), hash = (label, x) => digest(cat(D, label, [0], x));
const kdf = (key, label, context, n) => Buffer.from(hkdfSync('sha384', key, Buffer.alloc(0), cat(D, label, [0], context), n));
const header = kind => cat('VLTC', [1, kind, 1, 0]);

// Call this once with the 20 bytes of the code. Keep the result in the
// platform's secret store and erase the code.
export function fromCode(code) { const id = hash('connect', code).subarray(0, 16); return {id, key: kdf(code, 'connect', id, 32)}; }

// ML-KEM-1024 comes from Node 24.7 or newer, or else from OpenSSL 3.5. The
// private key goes through a pipe and never touches the disk.
const openssl = (args, input) => execFileSync(process.env.OPENSSL ?? 'openssl', args, {input, stdio: ['pipe', 'pipe', 'ignore']});
const [major, minor] = process.versions.node.split('.').map(Number);
const lattice = major > 24 || major === 24 && minor >= 7 ? {
  make() { const k = generateKeyPairSync('ml-kem-1024'); return {key: k.privateKey, open: k.publicKey.export({format: 'der', type: 'spki'}).subarray(-1568)}; },
  take: (key, x) => crypto.decapsulate(key, x),
} : {
  make() { const key = openssl(['genpkey', '-algorithm', 'ML-KEM-1024']); return {key, open: openssl(['pkey', '-pubout', '-outform', 'DER'], key).subarray(-1568)}; },
  take(key, x) { const dir = mkdtempSync(join(tmpdir(), 'kem-')); try { const file = join(dir, 'message'); writeFileSync(file, x); return openssl(['pkeyutl', '-decap', '-inkey', '/dev/stdin', '-in', file], key); } finally { rmSync(dir, {recursive: true, force: true}); } },
};
function freshKey() {
  const k = lattice.make(), x = generateKeyPairSync('x25519'), open = cat(k.open, x.publicKey.export({format: 'der', type: 'spki'}).subarray(-32));
  return {open, take(kem) {
    const once = createPublicKey({key: cat(Buffer.from('302a300506032b656e032100', 'hex'), kem.subarray(1568)), format: 'der', type: 'spki'});
    const second = diffieHellman({privateKey: x.privateKey, publicKey: once}); need(second.some(v => v), 'X25519');
    return kdf(cat(lattice.take(k.key, kem.subarray(0, 1568)), second), 'hybrid', digest(cat(kem, open)), 32);
  }};
}
function crypt(encrypt, key, count, prefix, x) {
  const k = kdf(key, 'frame', digest(cat(u32(8), u64(count), prefix)), 44), c = (encrypt ? createCipheriv : createDecipheriv)('aes-256-gcm', k.subarray(0, 32), k.subarray(32));
  k.fill(0);
  c.setAAD(prefix); if (encrypt) return cat(c.update(x), c.final(), c.getAuthTag());
  c.setAuthTag(x.subarray(-16));
  const plain = c.update(x.subarray(0, -16));
  try { c.final(); return plain; } catch (e) { plain.fill(0); throw e; }
}

// where is what net.connect takes, such as {path: '/run/ds-vault.sock'}. To
// reach another machine, give open() a TLS connection instead.
export class Host {
  #con; #open; #now; #session; #line = Promise.resolve(); #kept = new Map(); #wait;
  #reads = Promise.resolve(); #generation = Symbol(); #active = new Set(); #opening;
  constructor({connection, where, open = () => connect(where), now = () => Date.now() / 1000, wait = 90_000}) { this.#con = connection; this.#open = open; this.#now = now; this.#wait = wait; }

  // Sends one request and gives the answer, or {refused: reason}. A refusal
  // 'unclear' also covers a connection that broke after the request went out.
  // Requests go one after the other. None is ever sent again by itself.
  ask(q) {
    const generation = this.#generation;
    const run = this.#line.then(() => this.#ask(q, generation));
    this.#line = run.then(() => {}, () => {});
    return run;
  }
  async #ask(q, generation) {
    if (generation !== this.#generation) return {refused: 'offline'};
    let s; try { s = await this.#ready(); } catch { this.#disconnect(); return {refused: 'offline'}; }
    if (generation !== this.#generation) { this.#disconnect(); return {refused: 'offline'}; }
    try {
      const answer = await s.ask(q);
      return generation === this.#generation ? answer : {refused: 'unclear'};
    } catch { this.#disconnect(); return {refused: 'unclear'}; }
  }
  async #ready() {
    if (this.#session && !this.#session.shut && this.#now() - this.#session.since < 3300) return this.#session; this.#disconnect();
    this.#opening = this.#open();
    try { return this.#session = await start(this.#con, this.#opening, this.#now(), this.#wait); }
    finally { this.#opening = undefined; }
  }
  #disconnect() { this.#session?.end(); this.#session = undefined; }
  close() {
    this.#generation = Symbol();
    for (const buffers of this.#active) for (const b of buffers) b.fill(0);
    this.#active.clear();
    for (const item of this.#kept.keys()) this.#forget(item);
    this.#opening?.destroy();
    this.#disconnect();
  }

  #forget(item) {
    const entry = this.#kept.get(item);
    if (!entry) return;
    clearTimeout(entry.timer);
    entry.ciphertext.fill(0);
    entry.key = undefined;
    this.#kept.delete(item);
  }
  #keep(item, entry, seconds) {
    // The timer closes over the sealed entry only, never the caller's buffers.
    entry.timer = setTimeout(() => {
      if (this.#kept.get(item) === entry) this.#forget(item);
    }, seconds * 1000);
    entry.timer.unref();
    this.#kept.set(item, entry);
  }

  // Use this when possible. The callback may be async. Do not retain copies.
  async withValues(item, work, options) {
    const generation = this.#generation;
    const values = await this.values(item, options);
    const buffers = Object.values(values);
    this.#active.add(buffers);
    try {
      need(generation === this.#generation, 'client closed');
      const result = await work(values);
      need(generation === this.#generation, 'client closed');
      return result;
    } finally {
      this.#active.delete(buffers);
      for (const b of buffers) b.fill(0);
    }
  }

  // Each call returns new, caller-owned buffers. Wipe them after use.
  // Serialize reads so a failed login cannot race an earlier cache miss.
  values(item, {failed = false} = {}) {
    const generation = this.#generation;
    const run = this.#reads.then(() => this.#values(item, failed, generation));
    // A settled queue promise must not retain the previous plaintext result.
    this.#reads = run.then(() => {}, () => {});
    return run;
  }

  async #values(item, failed, generation) {
    need(generation === this.#generation, 'client closed');
    const old = this.#kept.get(item), now = this.#now();
    if (old && !failed && now >= old.since && now < old.until) {
      let values;
      try { values = await openValues(item, old); }
      catch { this.#forget(item); throw new Error('secret cache verification failed'); }
      const end = this.#now();
      if (this.#kept.get(item) === old && end >= now && end < old.until) return values;
      for (const b of Object.values(values)) b.fill(0);
      need(generation === this.#generation, 'client closed');
    }
    this.#forget(item);
    let a = await this.ask({op: 'get', item});
    if (a.refused === 'unclear' && generation === this.#generation) a = await this.ask({op: 'get', item});
    need(generation === this.#generation, 'client closed');
    if (a.refused) throw Object.assign(new Error('the host refused: ' + a.refused), {reason: a.refused});
    const since = this.#now();
    const ttl = Number.isInteger(a.fresh) && a.fresh > 0 && a.fresh <= 3600 ? a.fresh : 0;
    need(Array.isArray(a.values) && a.values.every(v => typeof v?.label === 'string' &&
      typeof v.value === 'string' && /^[A-Za-z0-9_-]*$/.test(v.value) && v.value.length % 4 !== 1), 'invalid values');
    const values = Object.fromEntries(a.values.map(v => {
      const b = Buffer.alloc(Buffer.byteLength(v.value, 'base64url'));
      b.write(v.value, 'base64url');
      return [v.label, b];
    }));
    a = undefined;
    const buffers = Object.values(values);
    this.#active.add(buffers);
    try {
      if (ttl > 0 && Number.isFinite(since)) {
        const entry = await sealValues(item, since + ttl, values);
        const end = this.#now();
        need(generation === this.#generation, 'client closed');
        need(end >= since && end < entry.until, 'secret expired');
        this.#keep(item, {...entry, since}, entry.until - end);
      }
      return values;
    } catch (e) {
      for (const b of buffers) b.fill(0);
      throw e;
    } finally {
      this.#active.delete(buffers);
    }
  }
}

function encodeFrame(q) {
  const json = JSON.stringify(q), length = Buffer.byteLength(json);
  const bytes = Buffer.alloc(Math.ceil((4 + length) / 1024) * 1024);
  bytes.writeUInt32BE(length);
  bytes.write(json, 4);
  return bytes;
}

async function start({id, key}, socket, since, wait) {
  let got = Buffer.alloc(0), waiting, dead = false, keys;
  const fail = () => { dead = s.shut = true; keys?.fill(0); waiting?.no(new Error('the connection ended')); };
  const s = {since, shut: false, end() { fail(); socket.destroy(); }};
  const look = () => { if (!waiting || got.length < 4) return; const n = got.readUInt32BE(0); if (n > 65536) return s.end(); if (got.length < 4 + n) return; const x = got.subarray(4, 4 + n); got = got.subarray(4 + n); const w = waiting; waiting = undefined; w.yes(x); };
  socket.on('data', x => { got = cat(got, x); if (got.length > 70000) s.end(); else look(); }); socket.on('error', fail); socket.on('close', fail);
  const trade = x => new Promise((yes, no) => {
    if (dead) return no(new Error('the connection ended')); const timer = setTimeout(() => { s.end(); no(new Error('no answer in time')); }, wait), done = f => v => { clearTimeout(timer); waiting = undefined; f(v); };
    waiting = {yes: done(yes), no: done(no)}; socket.write(cat(u32(x.length), x)); look();
  });
  try {
    const mine = freshKey(), hello = cat(header(5), id, randomBytes(32), mine.open), welcome = await trade(hello); // a new key for every session
    need(welcome.length === 1656 && welcome.subarray(0, 8).equals(header(6)) && timingSafeEqual(welcome.subarray(8, 24), id), 'welcome');
    need(!dead, 'the connection ended');
    keys = kdf(cat(key, mine.take(welcome.subarray(56))), 'service', digest(cat(hello, welcome)), 64);
    let count = 0;
    s.ask = async q => {
      need(!dead, 'the connection ended');
      count++;
      const out = cat(header(7), id, u64(count));
      const request = encodeFrame(q);
      let sealed;
      try { sealed = crypt(true, keys.subarray(0, 32), count, out, request); }
      finally { request.fill(0); }
      const x = await trade(cat(out, sealed));
      const prefix = cat(header(8), id, u64(count)); need(x.length >= 1072 && x.length <= 65536 && (x.length - 48) % 1024 === 0 && x.subarray(0, 32).equals(prefix), 'frame');
      const body = crypt(false, keys.subarray(32), count, prefix, x.subarray(32));
      try {
        const n = body.readUInt32BE(0);
        need(body.length === Math.ceil((4 + n) / 1024) * 1024 && body.subarray(4 + n).every(v => v === 0), 'padding');
        const a = JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(body.subarray(4, 4 + n)));
        need(a && (a.ok === true || typeof a.refused === 'string'), 'answer');
        return a;
      } finally { body.fill(0); }
    };
    const hi = await s.ask({op: 'status'}); need(hi.ok === true, 'status'); return s; // a host without the key fails here, before any real request
  } catch (e) { s.end(); throw e; }
}
