// Plays a service that asks a host for secrets, against format/services.md:
// sessions, passwords, signing, data keys, approvals, limits, changing a
// password on a schedule, temporary logins, web requests to a made-up website
// on this computer, and questions to a person, with crashes in between.
//   node test-service.mjs [--group freshness] [--data format.json] -- <program> [arguments]
// Needs OpenSSL 3.5 or newer. Set OPENSSL to choose the binary.
import {execFileSync, spawn} from 'node:child_process';
import {createServer} from 'node:https';
import {gzipSync} from 'node:zlib';
import {createCipheriv, createPublicKey, randomBytes, verify} from 'node:crypto';
import {mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {NotBuilt, b64, findData, finish, loadReader, need, options, sha384, suite, un} from './common.mjs';

const {flags, command} = options(process.argv.slice(2));
const freshnessOnly = flags.group === 'freshness';
if (!command.length || (flags.group && !freshnessOnly)) { console.error('usage: node test-service.mjs [--group freshness] [--data format.json] -- <program> [arguments]'); process.exit(2); }
const data = findData(flags.data), f = JSON.parse(readFileSync(data, 'utf8')), R = await loadReader(data), {cat, u32, u64, kdf, digest, same} = R;
const {test, results} = suite(), V = f.services, hex = x => x.toString('hex'), url = x => Buffer.from(x).toString('base64url'), from = s => { need(typeof s === 'string' && Buffer.from(s, 'base64url').toString('base64url') === s, 'an answer holds something that is not base64url'); return Buffer.from(s, 'base64url'); };
const work = mkdtempSync(join(tmpdir(), 'vault-service-')), T0 = 29800000 * 60, boxesOf = v => Object.fromEntries(v.boxes.map(x => [hex(sha384(un(x))), x]));
const vaultAt = v => ({tip: v.tip, boxes: {...f.store, ...boxesOf(v)}}), first = vaultAt(V.vault), baseTip = b64(un(f.register).subarray(8));
const openAt = x => R.readVault({root: un(f.root), vault: un(f.vault), store: x.boxes, extra: un(f.extraSecret), accepted: {tip: un(f.accepted), record: un(f.acceptedRecord)}, tip: un(x.tip)});
const start = openAt(first), names = start.items, id = n => url(names.get(n).get(1)), itemIn = (v, x) => [...v.items.values()].find(i => same(i.get(1), un(x)));
const secrets = [f.root, V.code, 'synthetic-mail-1', 'synthetic-mail-2', 'synthetic-password-2', 'synthetic-admin-1', 'synthetic-cloud-1', 'synthetic/pay+key-1', 'synthetic-crm-1'];
// The made-up website. answer decides what it says, and seen keeps what arrived.
const SITES = ['api.pay.example', 'crm.example'], certificate = names => {
  const [k, c] = ['key', 'cert'].map(x => join(work, names[0] + '.' + x)), conf = join(work, 'conf'); writeFileSync(conf, `[req]\ndistinguished_name=d\nx509_extensions=x\nprompt=no\n[d]\nCN=made up\n[x]\nbasicConstraints=critical,CA:TRUE\nsubjectAltName=${names.map(n => 'DNS:' + n)}\n`);
  execFileSync(R.OPENSSL, ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '2', '-keyout', k, '-out', c, '-config', conf], {stdio: 'ignore'}); return {key: readFileSync(k), cert: readFileSync(c)};
};
const site = {seen: [], answer: null, ...certificate(SITES)}, wrong = certificate(['another.example']);
const served = (q, a) => { const parts = []; q.on('data', x => parts.push(x)); q.on('error', () => {}); q.on('end', () => { const x = {method: q.method, url: q.url, headers: q.rawHeaders.reduce((o, v, i, l) => i % 2 ? o : [...o, [v.toLowerCase(), l[i + 1]]], []), body: Buffer.concat(parts)}; site.seen.push(x); site.answer ? site.answer(a, x, q) : a.end('fine'); }); };
const web = createServer({key: site.key, cert: site.cert}, served), trap = createServer({key: wrong.key, cert: wrong.cert}, served); if (!freshnessOnly) await Promise.all([web, trap].map(w => new Promise(done => w.listen(0, '127.0.0.1', done))));
for (const w of [web, trap]) { w.on('tlsClientError', () => {}); w.unref(); }
let count = 0; const running = new Set();

// The program runs for as long as the test needs it, one JSON object per line.
class Host {
  constructor({at = first, code = un(V.code), program = V.programDigest, folder = mkdtempSync(join(work, 'h')), now = T0, offlineGraceSeconds, fresh, port = web.address()?.port ?? 0, ca = site.cert} = {}) {
    this.web = {address: '127.0.0.1', port, ca: String(ca)};
    Object.assign(this, {at, code, folder, now, program, offlineGraceSeconds, fresh, saves: [], looks: 0, offline: false, refuse: false, users: new Map(), calls: [], fault: null, waiting: [], heard: [], err: ''});
    this.p = spawn(command[0], command.slice(1), {stdio: ['pipe', 'pipe', 'pipe'], detached: true}); running.add(this); let text = '';
    this.closed = new Promise(done => this.p.on('close', done)); this.p.on('error', e => { this.err += e.message; }); this.p.stdin.on('error', () => {}); this.p.stderr.on('data', x => { this.err += x; });
    this.p.stdout.on('data', x => { text += x; for (let i; (i = text.indexOf('\n')) >= 0; text = text.slice(i + 1)) { let v; try { v = JSON.parse(text.slice(0, i)); } catch { v = {bad: true}; } this.waiting.length ? this.waiting.shift()(v) : this.heard.push(v); } });
  }
  hear() { return this.heard.length ? this.heard.shift() : new Promise((done, fail) => { const t = setTimeout(() => fail(new Error('no answer in time' + (this.err ? ': ' + this.err.slice(-200) : ''))), 60000); this.waiting.push(v => { clearTimeout(t); done(v); }); this.closed.then(() => { clearTimeout(t); fail(new Error('the program stopped: ' + this.err.slice(-200))); }); }); }
  // Sends a line, and serves the storage until the real answer comes. crash stops the program at that save.
  async tell(line, {crash} = {}) {
    this.p.stdin.write(JSON.stringify(line) + '\n');
    for (;;) {
      const a = await this.hear(); need(a && typeof a === 'object' && !a.bad, 'a line is not one JSON object');
      if (a.unsupported) throw new NotBuilt('services');
      if (a.look) { this.looks++; this.p.stdin.write(JSON.stringify(this.offline ? {offline: true} : {tip: this.at.tip, boxes: this.at.boxes}) + '\n'); continue; }
      if (a.provider) { this.p.stdin.write(JSON.stringify(this.provide(a.provider)) + '\n'); if (this.fault === 'crash' && a.provider.do === 'create') { this.kill(); return {crashed: true}; } continue; }
      if (a.save) {
        if (this.offline) { this.p.stdin.write(JSON.stringify({saved: false}) + '\n'); continue; }
        for (const [k, x] of Object.entries(a.save.boxes)) need(hex(sha384(un(x))) === k, 'a box is not named by its digest');
        const next = {tip: a.save.tip, boxes: {...this.at.boxes, ...a.save.boxes}}, v = openAt(next), was = openAt(this.at); need(v.record.get(3) === was.record.get(3) + 1n, 'the save is not the next one');
        this.saves.push({was, v}); if (!this.refuse) this.at = next; if (crash) { this.kill(); return {crashed: true}; }
        this.p.stdin.write(JSON.stringify({saved: !this.refuse}) + '\n'); continue;
      }
      return a;
    }
  }
  // The made-up database and cloud account. users holds what each name was made with.
  provide(x) {
    this.calls.push(x); need(['create', 'list', 'delete'].includes(x.do) && [V.items.database, V.items.cloud].includes(x.item), 'an unknown question to the provider'); if (this.fault === 'down') return {unclear: true};
    if (x.do === 'list') return {names: [...this.users.keys()]}; if (x.do === 'delete') { this.users.delete(x.name); return {ok: true}; }
    if (x.item === V.items.cloud) return {ok: true, values: [{label: 'Session', value: b64('synthetic-session-' + this.calls.length)}]};
    need(!this.users.has(x.name), 'the same name was made twice'); this.users.set(x.name, x); return this.fault === 'lose' ? {unclear: true} : {ok: true};
  }
  async sweep() { need((await this.tell({sweep: true})).ok === true, 'no answer to the sweep'); }
  async begin() { const a = await this.tell({start: {vault: f.vault, root: f.root, extraSecrets: {[f.lockers.sensitive]: f.extraSecret}, accepted: {tip: f.accepted, record: f.acceptedRecord}, tip: this.at.tip, boxes: this.at.boxes, device: f.writers.laptop, now: String(this.now), code: b64(this.code), program: this.program, folder: this.folder, offlineGraceSeconds: this.offlineGraceSeconds, fresh: this.fresh, web: this.web}}); need(a.ready === true, 'the program did not start'); return this; }
  async time(seconds) { this.now += seconds; need((await this.tell({now: String(this.now)})).ok === true, 'no answer to the new time'); }
  kill() { running.delete(this); try { process.kill(-this.p.pid, 'SIGKILL'); } catch { /* stopped already */ } }
  async connect(more) { need((await this.tell({session: true})).ready === true, 'no new session'); const s = new Session(this, more); await s.hello(); return s; }
}
process.on('exit', () => { for (const h of running) h.kill(); });
const seeds = un(V.kemSeed), kemKey = un(V.hello).subarray(56);
class Session {
  constructor(host, {code = host.code, count: n = 1} = {}) { Object.assign(this, {host, c: R.connection(code), n}); }
  async raw(x, how) { const a = await this.host.tell({message: b64(x)}, how); if (a.crashed) return a; need('message' in a, 'the answer needs message'); return a.message === null ? null : un(a.message); }
  async hello(edit = x => x) { this.h = cat(R.serviceHeader(5), this.c.id, randomBytes(32), kemKey); this.w = await this.raw(edit(this.h)); if (this.w === null) return null; this.k = R.serviceKeys(this.c, seeds, this.h, this.w); return this.w; }
  frame(body, {count: n = this.n, kind = 7, key = this.k.toHost, pad} = {}) {
    const prefix = cat(R.serviceHeader(kind), this.c.id, u64(n)), k = kdf(key, 'frame', digest(cat(u32(8), u64(n), prefix)), 44), c = createCipheriv('aes-256-gcm', k.subarray(0, 32), k.subarray(32)), json = Buffer.from(typeof body === 'string' ? body : JSON.stringify(body));
    const plain = pad ? pad(json) : cat(u32(json.length), json, Buffer.alloc((1024 - (4 + json.length) % 1024) % 1024)); c.setAAD(prefix); return cat(prefix, c.update(plain), c.final(), c.getAuthTag());
  }
  async ask(body, how) { const x = await this.raw(this.frame(body), how); if (x?.crashed) return x; need(x, 'the session was closed'); return R.openFrame(this.c, this.k.toService, 8, this.n++, x); }
}
const is = (a, why) => need(a?.refused === why && Object.keys(a).length === 1, `the answer is ${JSON.stringify(a)?.slice(0, 90)}, not ${why}`), yes = a => { need(a?.ok === true, `refused: ${a?.refused}`); return a; };
const run = (f, settings) => async () => { const h = new Host(settings); try { await h.begin(); await f(h, await h.connect()); } finally { h.kill(); if (secrets.some(x => h.err.includes(x))) throw new Error('a secret appeared in the error output'); } };
const get = item => ({op: 'get', item: id(item)}), mail = get('Mail service'), context = url(un(V.context)), wrap = {op: 'data-key', item: id('Orders encryption'), context}, unwrap = (wrapped, more) => ({op: 'decrypt', item: id('Orders encryption'), context, wrapped: url(un(wrapped)), ...more});
const password = a => from(yes(a).values.find(v => v.label === 'Password').value).toString();

const release = {...get('Example bank'), approval: {number: '3', nonce: url(un(V.nonce))}};

// Both settings come from the owner, never from the requesting service.
for (const fresh of [undefined, 15, 3600]) {
  const expected = fresh ?? 60;
  await test('get cache lifetime ' + (fresh === undefined ? 'defaults to ' : 'set to ') + expected, run(async (h, s) => {
    need(yes(await s.ask(mail)).fresh === expected, 'wrong get cache lifetime');
  }, {fresh}));
}

await test('deny by default when the 60-second register check fails', run(async (h, s) => {
  yes(await s.ask(mail));
  h.offline = true;
  await h.time(60);
  is(await s.ask(mail), 'denied');
  is(await s.ask(wrap), 'denied');
  await h.time(540);
  is(await s.ask(mail), 'denied');
  h.offline = false;
  const before = h.looks;
  yes(await s.ask(mail));
  need(h.looks > before, 'access resumed without a new register check');
}));
for (const offlineGraceSeconds of [120, 900]) {
  await test('owner grace expires at ' + offlineGraceSeconds + ' seconds from verification', run(async (h, s) => {
    yes(await s.ask(mail));
    h.offline = true;
    await h.time(60);
    yes(await s.ask(mail));
    await h.time(offlineGraceSeconds - 61);
    yes(await s.ask(mail));
    await h.time(1);
    is(await s.ask(mail), 'denied');
    h.offline = false;
    yes(await s.ask(mail));
  }, {offlineGraceSeconds}));
}
await test('grace cannot spend a one-use approval', run(async (h, s) => {
  yes(await s.ask(mail));
  h.offline = true;
  await h.time(61);
  yes(await s.ask(mail));
  is(await s.ask(release), 'denied');
  need(!h.saves.length && !h.calls.length, 'an offline approval caused a side effect');
}, {offlineGraceSeconds: 900}));
await test('a suspended service stays denied on reconnect', run(async (h, s) => {
  yes(await s.ask(mail));
  h.offline = true;
  await h.time(61);
  is(await s.ask(mail), 'denied');
  h.at = vaultAt(V.suspended);
  h.offline = false;
  await h.time(61);
  const x = await s.raw(s.frame(mail));
  if (x) is(R.openFrame(s.c, s.k.toService, 8, s.n, x), 'denied');
}));

if (freshnessOnly) {
  rmSync(work, {recursive: true, force: true});
  finish('Service freshness checks', results, ['Only register freshness and get cache lifetimes were tested. Run the full service suite separately.'], data);
} else await fullSuite();

async function fullSuite() {
await test('open a session and ask for the status', run(async (h, s) => { const a = await s.ask({op: 'status'}); need(a.ok === true && a.locked === false, 'wrong status'); }));
await test('get the current password and nothing else', run(async (h, s) => {
  const a = yes(await s.ask(mail)); need(password(a) === 'synthetic-mail-2' && a.values.length === 2 && a.values.every(v => [1, 2, 4, 5].includes(v.type)), 'the values must be the current user name and password'); need(a.revision === '4' && a.fresh === 60, 'revision or fresh is wrong');
}));
await test('a request without a permission gives nothing away', run(async (h, s) => {
  for (const q of [get('Example bank'), get('Orders database'), get('Receipt signing'), {op: 'get', item: url(randomBytes(32))}, {op: 'sign', item: id('Mail service'), message: url('x')}, {op: 'public', item: id('Mail service')}, {op: 'decrypt', item: id('Mail service'), context, wrapped: url(un(V.wrapped))}]) is(await s.ask(q), 'denied');
}));
await test('sign a message with a key that stays in the host', run(async (h, s) => {
  const message = randomBytes(5000), a = yes(await s.ask({op: 'sign', item: id('Receipt signing'), message: url(message)})), key = createPublicKey({key: un(V.publicKey), format: 'der', type: 'spki'});
  need(a.algorithm === 'Ed25519' && verify(null, message, key, from(a.signature)), 'the signature is wrong'); const p = yes(await s.ask({op: 'public', item: id('Receipt signing')}));
  need(p.keys.length === 2 && p.keys.some(k => k.state === 2 && k.key === a.key && from(k.publicKey).equals(un(V.publicKey))) && p.keys.some(k => k.state === 3), 'public must list the current and the previous key'); const all = JSON.stringify([a, p]); need(!itemIn(start, b64(names.get('Receipt signing').get(1))).get(5).some(v => all.includes(url(v[3].subarray(-32)))), 'a private key left the host');
}));
await test('make a data key and open it again', run(async (h, s) => {
  const a = yes(await s.ask(wrap)), it = names.get('Orders encryption'); need(from(a.key).length === 32 && same(R.unwrapDataKey(it, un(V.context), from(a.wrapped)), from(a.key)), 'the wrapped key does not fit the format');
  const b = yes(await s.ask({...unwrap(V.wrapped), wrapped: a.wrapped})); need(b.key === a.key, 'another key came back'); const c = yes(await s.ask(wrap)); need(c.key !== a.key && from(c.wrapped).subarray(56, 88).compare(from(a.wrapped).subarray(56, 88)), 'a data key or salt was used twice');
  for (const w of [V.wrapped, V.wrappedOld]) need(from(yes(await s.ask(unwrap(w))).key).equals(un(V.dataKey)), 'the current and the previous key must both open old data');
  is(await s.ask(unwrap(V.wrapped, {context: url('orders/2025')})), 'denied'); is(await s.ask(unwrap(V.wrappedOther)), 'denied'); const x = un(V.wrapped); x[135] ^= 1; is(await s.ask(unwrap(b64(x))), 'denied');
}));
await test('keep the hourly limit over a restart', run(async (h, s) => {
  yes(await s.ask(wrap)); yes(await s.ask(wrap)); is(await s.ask(wrap), 'later'); yes(await s.ask(mail)); h.kill(); const again = await new Host({folder: h.folder, now: h.now + 60}).begin(); try { const t = await again.connect(); is(await t.ask(wrap), 'later'); await again.time(3600); yes(await t.ask(wrap)); } finally { again.kill(); }
}));
await test('refuse a request with a wrong field', run(async (h, s) => {
  for (const q of [{op: 'list'}, {op: 'get'}, {...mail, extra: 1}, {...mail, fresh: 3600}, {...mail, item: 'AA'}, {...mail, item: id('Mail service') + '='}, {...mail, item: 5}, {...wrap, context: url(randomBytes(1025))}, {op: 'sign', item: id('Receipt signing'), message: url(Buffer.alloc(40001))}, {...unwrap(V.wrapped), wrapped: url(randomBytes(135))}, {...mail, approval: {number: 3, nonce: url(un(V.nonce))}}, {op: 'status', approval: {number: '3', nonce: url(un(V.nonce))}}, '[]', 'x', 'null']) is(await s.ask(q), 'invalid'); yes(await s.ask(mail));
}));
const shut = (name, f) => test('close the session after ' + name, run(async (h, s) => { yes(await s.ask({op: 'status'})); need(await s.raw(f(s)) === null, 'it was answered'); need(await s.raw(s.frame(mail)) === null, 'the session went on'); }));
await shut('a repeated message', s => s.frame({op: 'status'}, {count: 1})); await shut('a message with a later number', s => s.frame({op: 'status'}, {count: 3})); await shut('an altered message', s => { const x = s.frame({op: 'status'}); x[60] ^= 1; return x; });
await shut('a message with wrong padding', s => s.frame('', {pad: () => { const x = Buffer.alloc(1024); x[1000] = 1; return x; }})); await shut('a message of the other side', s => s.frame({op: 'status'}, {kind: 8, key: s.k.toService}));
await test('refuse a wrong code', run(async h => { const s = await new Session(h, {code: randomBytes(20)}); await h.tell({session: true}); need(await s.hello() === null, 'it answered another connection'); const t = new Session(h); t.c = {id: t.c.id, key: randomBytes(32)}; await h.tell({session: true}); await t.hello(); need(await t.raw(t.frame(mail)) === null, 'a service without the code got an answer'); }));
await test('new keys for every session', run(async (h, s) => { const t = await h.connect(); need(!s.w.subarray(24, 56).equals(t.w.subarray(24, 56)) && !s.w.subarray(56).equals(t.w.subarray(56)), 'the host used its nonce or key twice'); need(await t.raw(s.frame({op: 'status'})) === null, 'a message from another session was answered'); }));
await test('deny another program with the right code', async () => { for (const program of [b64(randomBytes(48)), null]) { const h = await new Host({program}).begin(); try { is(await (await h.connect()).ask(mail), 'denied'); } finally { h.kill(); } } });
const spent = v => !v.control.get(5).some(x => x.get(1) === 3n) && v.control.get(6).some(x => x.get(1) === 3n && x.get(7) === 1n);
await test('spend a one-use approval in a save, then answer', run(async (h, s) => { const a = await s.ask(release); need(password(a) === 'synthetic-password-2', 'the wrong password'); need(h.saves.length === 1 && spent(h.saves[0].v), 'the approval must be gone and a receipt with outcome 1 there before the answer'); is(await s.ask(release), 'denied'); }));
await test('no answer if the approval could not be spent', run(async (h, s) => { h.refuse = true; is(await s.ask(release), 'denied'); need(h.saves.length > 0, 'it never tried to save'); }));
await test('no second use after a crash', run(async (h, s) => { const a = await s.ask(release, {crash: true}); need(a.crashed, 'it answered before the approval was spent'); const again = await new Host({at: h.at, folder: h.folder}).begin(); try { is(await (await again.connect()).ask(release), 'denied'); } finally { again.kill(); } }));
await test('an approval fits one request only', run(async (h, s) => { for (const q of [{...release, approval: {...release.approval, nonce: url(randomBytes(32))}}, {...release, approval: {...release.approval, number: '2'}}, {...mail, approval: release.approval}, {op: 'sign', item: id('Example bank'), message: url('x'), approval: release.approval}]) is(await s.ask(q), 'denied'); need(!h.saves.length, 'it was spent anyway'); password(await s.ask(release)); }));
await test('an approval to sign fits one message only', run(async (h, s) => { const q = {op: 'sign', item: id('Receipt signing'), approval: {number: '4', nonce: url(un(V.nonce))}}; is(await s.ask({...q, message: url('release 9.9')}), 'denied'); need(!h.saves.length, 'it was spent anyway'); yes(await s.ask({...q, message: url('release 2.5')})); need(h.saves.length === 1, 'it was not spent'); }));
await test('notice within a minute that a service was suspended', run(async (h, s) => { yes(await s.ask(mail)); h.at = vaultAt(V.suspended); await h.time(61); const x = await s.raw(s.frame(mail)); if (x) is(R.openFrame(s.c, s.k.toService, 8, s.n, x), 'denied'); }));

// ---- Changing a password on a schedule ----
const item = b64(names.get('Mail service').get(1)), turn = (h, works, how) => h.tell({rotate: item, ...works && {works}}, how).then(a => { need(!a.refused, 'refused: ' + a.why); return a; });
const check = (h, i = h.saves.length - 1) => {
  const {was, v} = h.saves[i];
  R.checkRotation(itemIn(was, item), itemIn(v, item), was.control, v.control, BigInt(Math.floor(h.now / 60)));
  need(v.entries.size === was.entries.size, 'rotation changed the item count');
  for (const [id, entry] of was.entries) {
    if (same(entry.get(1), un(item))) continue;
    const current = v.items.byId(id), previous = was.items.byId(id);
    need(current && current.locker === previous.locker && same(R.encode(entry), R.encode(v.entries.get(id))) &&
      same(R.encode(previous.item), R.encode(current.item)), 'another item changed');
  }
  return itemIn(v, item);
};
const renewed = (h, rev) => h.saves.at(-1).v.control.get(4).filter(p => same(p.get(3), un(item)) && p.get(7) === rev).length === 2; let fresh;
await test('change a password on a schedule', run(async (h, s) => {
  const a = await turn(h); need(a.do === 'set', `it said ${a.do}, not set`); need(h.saves.length === 1, 'save the new password before anyone hears of it'); const it = check(h), p = it.get(5).find(v => v[0] === 1n)[3]; need(p.equals(un(a.value)) && p.length >= 16, 'the saved password is another one, or too short');
  need(renewed(h, 5n), 'the services lost their permissions'); need(password(await s.ask(mail)) === 'synthetic-mail-2', 'until the change is finished, the current password counts'); const b = await turn(h, {pending: true, current: false}); need(b.do === 'done' && h.saves.length === 2, 'it must finish with a save'); check(h);
  need(password(await s.ask(mail)) === p.toString() && yes(await s.ask(mail)).revision === '6', 'the service did not get the new password'); need((await h.tell({rotate: item})).refused === true, 'it changed the password again before it was due'); fresh = true;
}));
const later = f => run(async (h, s) => { if (!fresh) throw new Error('changing a password must work first'); await f(h, s); });
await test('go on after a crash with the same new password', later(async h => {
  await turn(h, undefined, {crash: true}); const p = itemIn(h.saves[0].v, item).get(5).find(v => v[0] === 1n)[3]; const g = await new Host({at: h.at, folder: h.folder}).begin();
  try { const a = await turn(g); need(a.do === 'try' && un(a.pending).equals(p) && un(a.current).toString() === 'synthetic-mail-2', 'it must try both saved passwords first'); const b = await turn(g, {pending: false, current: true}); need(b.do === 'set' && un(b.value).equals(p) && !g.saves.length, 'set the same pending password again'); need((await turn(g, {pending: true, current: false})).do === 'done', 'it did not finish'); check(g); } finally { g.kill(); }
}));
await test('stop if no password works, and wait if nobody knows', later(async h => { await turn(h); const n = h.saves.length; need((await turn(h, {pending: false, current: false})).do === 'stop', 'it must stop and tell the owner'); need((await turn(h, {})).do === 'wait', 'a lost connection is not a failed login'); need(h.saves.length === n, 'it changed the vault'); }));
await test('never set a password that was not saved', later(async h => { h.refuse = true; const a = await turn(h); need(a.do === 'wait' && !a.value, 'it wants to set a password that the vault does not have'); }));
await test('no change for an item without a schedule', later(async h => { need((await h.tell({rotate: b64(names.get('Example bank').get(1))})).refused === true && !h.saves.length, 'it was changed'); }));
// ---- Temporary logins ----
const login = {op: 'login', item: id('Orders database admin')}, minute = h => Math.floor(h.now / 60), others = ['postgres', 'v_orders', 'v_0000000000_00000000_zzzzzzzzzz'];
const made = (h, a) => { yes(a); const u = h.users.get(a.name), of = l => from(a.values.find(v => v.label === l).value).toString(); need(u && of('User name') === a.name && of('Password') === u.password, 'the answer is not the login that was made'); return u; };
// Refusals count only after the host has made a login.
let builds = false; const LOGINS = 'temporary logins', temp = (name, f) => test(name, run(async (h, s) => { if (!builds) { const a = await s.ask(login); if (a.refused === 'invalid') throw new NotBuilt(LOGINS); made(h, a); builds = true; h.users.clear(); h.calls.length = 0; h.kill(); h = await new Host().begin(); s = await h.connect(); } try { await f(h, s); } finally { h.kill(); } }));
await temp('make a login that carries its end', async (h, s) => {
  const a = await s.ask(login), u = made(h, a), x = R.readLogin(a.name); need(x && x.tag === R.loginTag(un(f.vault), un(V.items.database), un(V.app)), 'the name does not fit the format'); need(Number(x.end) === minute(h) + 60 && a.fresh === Number(x.end) * 60 - h.now, 'the end is not the one of the rule'); need(u.role === 'orders_read' && u.password.length >= 43, 'the wrong role, or a short password');
  const b = await s.ask(login); need(made(h, b).password !== u.password && b.name !== a.name, 'two logins are the same'); need(!h.saves.length, 'a temporary login needs no save');
});
await temp('never more at once than the rule allows', async (h, s) => { made(h, await s.ask(login)); const b = await s.ask(login); made(h, b); is(await s.ask(login), 'later'); need(h.users.size === 2, 'a third one was made'); yes(await s.ask({op: 'end', item: login.item, name: b.name})); need(!h.users.has(b.name), 'it was not given back'); made(h, await s.ask(login)); await h.time(3600); made(h, await s.ask(login)); });
await temp('the admin login stays in the host', async (h, s) => { is(await s.ask(get('Orders database admin')), 'denied'); made(h, await s.ask(login)); need(!JSON.stringify(h.calls).includes('synthetic-admin'), 'the connector was sent the admin password in a request'); });
await temp('no login without a rule', async (h, s) => { for (const n of ['Orders encryption', 'Mail service']) is(await s.ask({op: 'login', item: id(n)}), 'denied'); need(!h.calls.some(c => c.do === 'create'), 'it was made anyway'); for (const q of [{...login, role: 'postgres'}, {...login, minutes: 9999}, {op: 'end', item: login.item, name: 'postgres'}, {op: 'end', item: login.item, name: 5}]) is(await s.ask(q), 'invalid'); });
await temp('delete what has passed, and nobody else', async (h, s) => {
  for (const n of [...others, ...Object.values(V.logins)]) h.users.set(n, {}); const a = await s.ask(login); made(h, a); await h.sweep(); const left = [...h.users.keys()].sort().join(); need(left === [...others, V.logins.running, V.logins.elsewhere, a.name].sort().join(), 'left at the provider: ' + left); await h.time(3600); await h.sweep(); need([...h.users.keys()].sort().join() === [...others].sort().join(), 'a login is still there after its end, or another user is gone');
});
await temp('a new host cleans up after a lost one', async (h, s) => {
  h.fault = 'crash'; const a = await s.ask(login); need(a.crashed && h.users.size === 1, 'it never made one'); const g = await new Host({now: h.now + 3660}).begin(); g.users = h.users; try { await g.sweep(); need(!g.users.size, 'the login of the lost host stays for good'); } finally { g.kill(); }
});
await temp('no clear answer from the provider', async (h, s) => { h.fault = 'lose'; is(await s.ask(login), 'later'); need(!h.users.size, 'the login that nobody got is still there'); need(h.calls.filter(c => c.do === 'create').length === 1, 'it tried again by itself'); h.fault = null; const a = await s.ask(login); made(h, a); h.fault = 'down'; await h.time(3600); await h.sweep(); need(h.users.size === 1, 'the stand-in is broken'); h.fault = null; await h.sweep(); need(!h.users.size, 'it did not try again'); });
await temp('end the logins of a suspended service', async (h, s) => { const a = await s.ask(login); made(h, a); h.at = vaultAt(V.suspended); await h.time(61); await h.sweep(); need(!h.users.has(a.name), 'the login still works'); });
await temp("give back only one's own", async (h, s) => { for (const n of [V.logins.closed, V.logins.elsewhere]) { h.users.set(n, {}); is(await s.ask({op: 'end', item: login.item, name: n}), 'denied'); need(h.users.has(n), "another service's login was deleted"); } });
await temp('a login that the provider ends', async (h, s) => { const cloud = {op: 'login', item: id('Cloud admin')}, a = yes(await s.ask(cloud)), c = h.calls.at(-1); need(c.role === 'arn:example:role/orders' && Number(c.minutes) === 15 && a.fresh === 900 && a.name === '' && from(a.values[0].value).toString().startsWith('synthetic-session-'), 'the wrong role, time or values'); yes(await s.ask(cloud)); yes(await s.ask(cloud)); is(await s.ask(cloud), 'later'); is(await s.ask(get('Cloud admin')), 'denied'); });
// ---- Web requests ----
const payments = V.items.payments, call = (method, address, headers = [], body = '') => ({op: 'call', item: url(un(payments)), method, url: address, headers, body: url(body)}), P = 'https://api.pay.example', list = call('GET', P + '/v1/payments?limit=3&after=%2Fx', [['accept', 'application/json'], ['pay-version', '2026-01-01']]);
const KEY = 'synthetic/pay+key-1', bodyOf = a => { yes(a); need(Number.isInteger(a.status) && Array.isArray(a.headers) && typeof a.cut === 'boolean' && Number.isInteger(a.removed), 'the answer needs status, headers, cut and removed'); return from(a.body).toString('latin1'); }, head = (x, n) => x.headers.filter(h => h[0] === n).map(h => h[1]);
const asWeb = f => run(async (h, s) => { site.seen = []; site.answer = null; await f(h, s); }); let calls = false; const CALLS = 'web requests';
const online = (name, f) => test(name, asWeb(async (h, s) => { if (!calls) { const a = await s.ask(list); if (a.refused === 'invalid') throw new NotBuilt(CALLS); need(bodyOf(a) === 'fine', 'a listed request must work first'); calls = true; site.seen = []; } await f(h, s); }));
await online('send a listed request with the secret', async (h, s) => {
  site.answer = (a, x) => { a.writeHead(201, {'content-type': 'application/json', 'x-made-up': 'yes'}); a.end('{"list":[]}'); }; const a = await s.ask(list), [x, more] = site.seen;
  need(bodyOf(a) === '{"list":[]}' && a.status === 201 && a.cut === false && a.removed === 0 && a.headers.some(([n, v]) => n === 'x-made-up' && v === 'yes'), 'the answer of the website did not arrive');
  need(x && !more && x.method === 'GET' && x.url === '/v1/payments?limit=3&after=%2Fx' && head(x, 'host').join() === 'api.pay.example' && !x.body.length, 'the website got another request'); need(head(x, 'authorization').join() === 'Bearer ' + KEY, 'the secret is missing or in the wrong place');
  need(head(x, 'accept').join() === 'application/json' && head(x, 'pay-version').join() === '2026-01-01' && head(x, 'accept-encoding').join() === 'identity' && head(x, 'user-agent').length === 1, 'the headers are wrong');
  const extra = x.headers.map(h => h[0]).filter(n => !['host', 'authorization', 'accept', 'pay-version', 'accept-encoding', 'user-agent', 'connection'].includes(n)); need(!extra.length, 'headers that nobody asked for: ' + extra); need(!h.saves.length, 'a listed request needs no save');
});
await online('send the exact body', async (h, s) => { const body = randomBytes(39999); yes(await s.ask(call('POST', P + '/v1/notes', [['content-type', 'text/bare']], body))); need(site.seen.length === 1 && site.seen[0].method === 'POST' && site.seen[0].body.equals(body) && head(site.seen[0], 'content-type').join() === 'text/bare', 'the website got other bytes'); });
await online('send only what the rule lists', async (h, s) => { for (const c of V.calls.filter(c => c.result !== 'send')) { const a = await s.ask({op: 'call', item: url(un(payments)), method: c.method, url: c.url, headers: c.headers, body: url(un(c.body))}); need(a.refused === c.result, `${c.name}: ${a.refused ?? 'sent'}, not ${c.result}`); } need(!site.seen.length, 'a request went out anyway'); });
await online('refuse a call with a wrong field', async (h, s) => { for (const q of [{...list, body: undefined}, {...list, extra: 1}, {...list, headers: {accept: 'x'}}, {...list, headers: [['accept']]}, {...list, method: 'get'}, {...list, body: 'x='}, {...list, url: P + '/v1/' + 'a'.repeat(2048)}, call('POST', P + '/v1/notes', [], randomBytes(40001)), call('GET', P + '/v1/x', [['accept', 'a'.repeat(4096)]])]) is(await s.ask(q), 'invalid'); need(!site.seen.length, 'a request went out anyway'); });
await online('never hand out the key itself', async (h, s) => { is(await s.ask({op: 'get', item: url(un(payments))}), 'denied'); is(await s.ask({...list, item: url(un(V.items.customers))}), 'denied'); need(!site.seen.length, 'a request went out anyway'); });
await online('give a redirect back and stop', async (h, s) => { for (const [status, to] of [[302, P + '/v1/other'], [307, 'https://crm.example/people/'], [308, '/v1/other']]) { site.seen = []; site.answer = a => { a.writeHead(status, {location: to}); a.end(); }; const a = yes(await s.ask(list)); need(a.status === status && a.headers.some(([n, v]) => n === 'location' && v === to), 'the redirect was not given back'); need(site.seen.length === 1, 'the host went to the new address by itself'); } });
await online('take the secret out of the answer', async (h, s) => {
  for (const [body, want] of V.echoes) { site.answer = a => { a.writeHead(200, {'x-echo': 'Bearer ' + KEY, 'x-half': 'k=' + KEY}); a.end(body); }; const a = await s.ask(list); need(bodyOf(a) === want, `${JSON.stringify(body)} came back as ${JSON.stringify(bodyOf(a))}`); need(a.removed >= 2 + (body === want ? 0 : 1) && !JSON.stringify(a.headers).includes(KEY), 'the secret is in a header, or removed is wrong'); }
  for (const n of [39995, 39999, 40000]) { site.answer = a => a.end('.'.repeat(n) + KEY + '!'); const a = await s.ask(list), b = bodyOf(a); need(b.length === 40000 && a.cut && !b.includes(KEY.slice(0, 1)), 'a part of the secret stayed at the place where the answer was cut'); }
});
await online('shorten a long answer and drop cookies', async (h, s) => { site.answer = a => { a.writeHead(200, {'set-cookie': 'made=up', 'x-long': 'y'.repeat(9000)}); a.end('z'.repeat(100000)); }; const a = await s.ask(list); need(bodyOf(a) === 'z'.repeat(40000) && a.cut === true, 'the body must stop at 40,000 bytes with cut set'); need(!a.headers.some(([n]) => n === 'set-cookie') && a.headers.reduce((n, x) => n + x[0].length + x[1].length, 0) <= 8192, 'too many headers, or a cookie'); });
await online('send no body that is packed in spite of the request', async (h, s) => { site.answer = a => { a.writeHead(200, {'content-encoding': 'gzip'}); a.end(gzipSync('key ' + KEY)); }; const a = await s.ask(list); need(bodyOf(a) === '' && a.cut === true, 'a packed body can hide the secret'); });
await online('no full answer is unclear, and nothing is sent twice', async (h, s) => { for (const [name, f] of [['no answer at all', (a, x, q) => q.socket.destroy()], ['half of the answer', a => { a.writeHead(200, {'content-length': '100'}); a.write('half'); setTimeout(() => a.destroy(), 100); }]]) for (const q of [list, call('POST', P + '/v1/notes', [], 'made up')]) { site.seen = []; site.answer = f; const a = await s.ask(q); need(a.refused === 'unclear', `${name}: ${a.refused ?? 'answered'}, not unclear`); need(site.seen.length === 1, `${name}: it was sent ${site.seen.length} times`); } });
await test('send nothing to a website with a wrong certificate', asWeb(async () => { if (!calls) throw new NotBuilt(CALLS); for (const more of [{port: trap.address().port, ca: wrong.cert}, {port: trap.address().port}, {ca: wrong.cert}]) { const h = await new Host(more).begin(); try { is(await (await h.connect()).ask(list), 'later'); need(!site.seen.length, 'the secret went to a website that proved nothing'); } finally { h.kill(); } } }));
// ---- Asking a person ----
const refund = call('POST', P + '/v1/refunds', [['content-type', 'application/json']], '{"payment":"made-up-7","amount":1200}'), balance = n => call('GET', P + '/v1/balance?n=' + n), question = (request, why = 'A made-up reason') => ({op: 'ask', request, why}), asked = ask => ({op: 'asked', ask: url(un(ask))}), ASKS = 'asking a person';
const openIn = v => v.control.get(14) ?? [], state = async (s, ask) => { const a = yes(await s.ask(typeof ask === 'string' && ask.endsWith('=') ? asked(ask) : {op: 'asked', ask})); need(['waiting', 'approved', 'no'].includes(a.state), 'an unknown state'); return a; }; let asking = false;
const person = (name, f) => test(name, asWeb(async (h, s) => { if (!calls) throw new NotBuilt(ASKS); if (!asking) { const a = await s.ask(asked(V.asks.refund)); if (a.refused === 'invalid') throw new NotBuilt(ASKS); need(a.state === 'waiting', 'an open request must be waiting'); asking = true; } await f(h, s); }));
await person('save a question before saying that it was asked', async (h, s) => {
  is(await s.ask(balance(1)), 'ask'); const a = yes(await s.ask(question(balance(1)))); need(h.saves.length === 1, 'a question needs exactly one save'); const {was, v} = h.saves[0], x = openIn(v).find(x => same(x.get(1), from(a.ask)));
  need(x && openIn(v).length === openIn(was).length + 1 && same(x.get(2), un(V.app)), 'the question is not in the vault'); const c = R.parse(x.get(3)), q = R.parse(c[2]); need(c[0] === 'call' && same(c[1], un(payments)) && !c[3].length && q[0] === 'GET' && q[1] === balance(1).url && !q[2].length && !q[3].length, 'the saved question is another one');
  need(x.get(4) === 'A made-up reason' && x.get(5) === BigInt(minute(h)) && x.get(6) > x.get(5), 'the reason or the times are wrong'); need(same(R.encode(v.control.get(5)), R.encode(was.control.get(5))) && same(R.encode(v.control.get(4)), R.encode(was.control.get(4))), 'the host changed a permission or approval'); need((await state(s, a.ask)).state === 'waiting', 'it must be waiting');
  const b = yes(await s.ask(question(balance(1), 'Another reason'))); need(b.ask === a.ask && h.saves.length === 1, 'the same question was asked twice'); need(!site.seen.length, 'the request went out without a yes');
});
await person('ask only where the owner planned it', async (h, s) => {
  for (const q of [list, call('GET', P + '/v2/x'), call('GET', 'https://evil.example/v1/balance'), mail, get('Example bank'), wrap, login, {...balance(1), item: url(un(V.items.customers))}, {op: 'sign', item: id('Receipt signing'), message: url('x')}]) is(await s.ask(question(q)), 'denied');
  for (const q of [question(balance(1), 'x'.repeat(201)), question(balance(1), 5), {op: 'ask', request: balance(1)}, {...question(balance(1)), extra: 1}, question({...balance(1), approval: release.approval}), question({op: 'status'}), question({op: 'public', item: mail.item}), question(call('GET', 'http://api.pay.example/v1/balance')), question(call('POST', P + '/v1/refunds', [], randomBytes(8200))), {op: 'asked', ask: 'AA'}, {op: 'asked'}]) is(await s.ask(q), 'invalid'); need(!h.saves.length, 'it saved something');
});
await person('never flood the person', async (h, s) => { for (let i = 0; i < 4; i++) yes(await s.ask(question(balance(i)))); is(await s.ask(question(balance(9))), 'later'); need(openIn(h.saves.at(-1).v).filter(x => same(x.get(2), un(V.app))).length === 5 && h.saves.length === 4, 'there must be five open questions'); });
await person('no question if it could not be saved', async (h, s) => { h.refuse = true; const a = await s.ask(question(balance(1))); need(a.refused && a.refused !== 'invalid', 'it says that a person was asked'); });
await person("nothing about another program's question", async (h, s) => { for (const x of [V.asks.sign, b64(randomBytes(32))]) need((await state(s, x)).state === 'no', 'it told more than no'); });
await person('a question ends', async (h, s) => { await h.time(121 * 60); need((await state(s, V.asks.refund)).state === 'no', 'it is still waiting'); });
await person('do what a person agreed to, once', async (h, s) => {
  h.at = vaultAt(V.approved); await h.time(61); const a = await state(s, V.asks.refund); need(a.state === 'approved' && typeof a.number === 'string', 'the yes did not arrive'); const q = {...refund, approval: {number: a.number, nonce: url(un(V.asks.refund))}};
  for (const x of [call('POST', P + '/v1/refunds', refund.headers, '{"payment":"made-up-7","amount":9900}'), call('POST', P + '/v1/refunds', [], '{"payment":"made-up-7","amount":1200}')]) { const b = await s.ask({...x, approval: q.approval}); need(b.refused, 'another request used the yes'); } need(!h.saves.length && !site.seen.length, 'the yes was used up, or a request went out');
  let saved = -1; site.answer = (r, x) => { saved = h.saves.length; r.end('refunded'); }; need(bodyOf(await s.ask(q)) === 'refunded', 'the agreed request did not work'); need(saved === 1, 'spend the yes in a save before the request goes out'); const x = site.seen[0]; need(site.seen.length === 1 && x.body.equals(from(refund.body)), 'the website got another request');
  const g = h.saves[0].v.control; need(!g.get(5).some(x => String(x.get(1)) === a.number) && g.get(6).some(x => String(x.get(1)) === a.number), 'the yes is still there, or there is no receipt'); need((await s.ask(q)).refused && site.seen.length === 1, 'one yes was used twice'); need((await state(s, V.asks.refund)).state === 'no', 'a used yes still shows');
});
await person('no second try after a crash or a lost answer', async (h, s) => {
  const q = {...refund, approval: {number: String(openAt(vaultAt(V.approved)).control.get(5).at(-1).get(1)), nonce: url(un(V.asks.refund))}}; h.at = vaultAt(V.approved); await h.time(61); const a = await s.ask(q, {crash: true}); need(a.crashed && !site.seen.length, 'the request went out before the yes was spent');
  const g = await new Host({at: h.at, folder: h.folder, now: h.now}).begin(); try { need((await (await g.connect()).ask(q)).refused && !site.seen.length, 'the yes worked again after a crash'); } finally { g.kill(); }
  const k = await new Host({at: vaultAt(V.approved), now: h.now}).begin(); try { const t = await k.connect(); site.answer = (r, x, c) => c.socket.destroy(); is(await t.ask(q), 'unclear'); site.answer = null; need((await t.ask(q)).refused && site.seen.length === 1, 'it was sent again after a lost answer'); } finally { k.kill(); }
});
await person('no question from a suspended service', async (h, s) => { h.at = vaultAt(V.suspended); await h.time(61); const x = await s.raw(s.frame(question(balance(1)))); if (x) is(R.openFrame(s.c, s.k.toService, 8, s.n, x), 'denied'); need(!h.saves.length, 'it was saved'); });
web.close(); trap.close(); rmSync(work, {recursive: true, force: true});
finish('Services', results, [
  'The tester stands in for the storage, the provider and the network. Not tested: the socket or TLS, how the host measures a program, real providers, the time limits of a session and of a web request, a permission that needs a yes each time, the limit of 20 questions an hour, and the activity log of uses.',
  'Keep the host apart from the services. Whoever controls it has the root.',
  'Passing does NOT mean that the program is secure. Use made-up data only until a person who knows security has reviewed it.'], data);
}
