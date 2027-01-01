// Tests a whole app over time: setup, restarts, locking, a lost cache, storage
// that misbehaves, a busy activity log, saves that are cut off, files, and
// restoring on a new computer. All of it uses made-up data.
//   node test-app.mjs [--data format.json] -- <program> [arguments]
// Needs OpenSSL 3.5 or newer. Set OPENSSL to choose the binary.
import {cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {randomBytes} from 'node:crypto';
import {NotBuilt, ask, b64, findData, finish, loadReader, need, options, sha384, suite, un, withoutStorage} from './common.mjs';

const {flags, command} = options(process.argv.slice(2));
if (!command.length) { console.error('usage: node test-app.mjs [--data format.json] -- <program> [arguments]'); process.exit(2); }
const data = findData(flags.data), R = await loadReader(data), {test, results} = suite(), hex = x => x.toString('hex');
const work = mkdtempSync(join(tmpdir(), 'vault-app-')), password = 'made-up vault password 7', chips = [];
const SECRET = 'Made-up-login-secret-31', DRAFT = 'Made-up-offline-secret-47', LONGEST = 15 * 60;
let now = 1788000000, count = 0;

// One made-up computer: the app's own files, its cache and the storage.
class Computer {
  constructor(from) {
    this.dir = join(work, String(++count));
    if (from) cpSync(from.dir, this.dir, {recursive: true}); else for (const x of ['state', 'cache', 'storage']) mkdirSync(join(this.dir, x), {recursive: true});
    Object.assign(this, {halves: from?.halves, vault: from?.vault, keys: from?.keys, deviceSecret: from?.deviceSecret ?? b64(randomBytes(32))});
    chips.push(this.deviceSecret);
  }
  at(x) { return join(this.dir, x); }
  // Starts the app, does the steps in order and stops it.
  async run(...steps) {
    const a = await ask(command, {op: 'app', state: this.at('state'), cache: this.at('cache'), storage: this.at('storage'), password, deviceSecret: this.deviceSecret, now: String(now), steps},
      {timeout: 240000, secrets: [password, SECRET, DRAFT, ...chips]});
    need(Array.isArray(a.results) && a.results.length === steps.length, 'the answer needs one result for each step');
    now += 60 + steps.reduce((n, s) => n + (s.seconds ?? 0), 0);
    for (const r of a.results) {
      need(typeof r.ok === 'boolean' && ['none', 'locked', 'open'].includes(r.state) && typeof r.saving === 'boolean', 'each result needs ok, state and saving');
      need(r.state === 'open' ? Array.isArray(r.items) : !r.items?.length, r.state === 'open' ? 'an open vault must list its items' : 'item names were given while the vault was not open');
    }
    this.lockSeconds = a.lockSeconds;
    return a.results;
  }
  get base() {
    const all = join(this.at('storage'), 'vaults-1'), found = existsSync(all) ? readdirSync(all).filter(x => /^[0-9a-f]{64}$/.test(x)) : [];
    need(found.length < 2, 'storage holds more than one register');
    return found[0] && join(all, found[0]);
  }
  get file() { return this.base && existsSync(join(this.base, 'register')) ? join(this.base, 'register') : undefined; }
  get register() { return this.file && readFileSync(this.file); }
  set register(x) { writeFileSync(this.file, x); }
  // Opens what is in storage with the project's own reader, from the kit alone.
  open() {
    need(this.register?.length === 64, 'there is no register with 64 bytes in storage');
    const store = {}, boxes = join(this.base, 'boxes');
    for (const a of readdirSync(boxes)) for (const b of readdirSync(join(boxes, a))) {
      const x = readFileSync(join(boxes, a, b));
      need(a === b.slice(0, 2) && hex(sha384(x)) === b, 'a box has the wrong name or place');
      store[b] = b64(x);
    }
    const root = R.joinKit(1, ...this.halves);
    return {...R.readVault({root, vault: this.vault, store, tip: this.register.subarray(8)}), store, root};
  }
  // Every line in the logs of all devices.
  log() {
    const v = this.open();
    return v.cover.get(6).flatMap(([id, number, address]) => R.readLog(R.kdf(v.root, 'activity', this.vault, 32), this.vault, id,
      v.control.get(1).find(d => R.same(d.get(1), id)).get(3), number, address, d => un(v.store[hex(d)])).flatMap(p => p.get(5)));
  }
  openings() { return this.log().filter(e => e[1] < 3n).length; }
  // A new computer that has nothing but the same storage.
  replacement() {
    const c = new Computer();
    cpSync(this.at('storage'), c.at('storage'), {recursive: true});
    return Object.assign(c, {halves: this.halves, vault: this.vault, keys: this.keys});
  }
  // What the owner types in there: the sheets and the location card.
  sheets(more) { return {do: 'restore', vault: b64(this.vault), register: b64(Buffer.from(this.base.split('/').at(-1), 'hex')), halves: this.halves, keys: this.keys, ...more}; }
}
// The public half of an ML-DSA-87 signing seed.
function publicKey(seed) {
  need(seed.length === 32, 'a key seed has 32 bytes');
  const private_ = R.der(0x30, R.cat([2, 1, 0], R.mldsa87, R.der(4, R.cat([0x80, 32], seed))));
  return R.ssl('pkey', '-inform', 'DER', '-in', R.tmp(private_), '-pubout', '-outform', 'DER').subarray(-2592);
}
const fail = r => 'failed: ' + String(r.why ?? 'no reason given').slice(0, 160);
const good = rs => { for (const r of rs) need(r.ok, fail(r)); return rs; };
const last = rs => rs.at(-1);
const unlock = {do: 'unlock'}, sync = {do: 'sync'}, bank = {do: 'add', name: 'bank', host: 'bank.example', username: 'sam', password: SECRET};
const add = name => ({...bank, name, host: name + '.example'}), saves = r => r.state === 'open' && r.saving;

// The keys on the screen must be the ones that the vault names.
function allShown(shown, record) {
  const keys = (shown ?? []).map(k => R.keyDigest(k.publicKey ? un(k.publicKey) : publicKey(un(k.seed))));
  const has = d => keys.some(k => R.same(k, d));
  const lost = record.get(17).filter(([, d]) => !has(d)).map(([role]) => role);
  need(!lost.length, 'the screen never shows the approval key for role ' + lost.join(', ') + ', so the person cannot keep it');
  need(![1n, 2n].includes(record.get(8)[0]) || has(record.get(10)), 'the screen never shows the recovery key, so the person cannot keep it');
}

// Setup, and what the person sees.
let ready, seen, owner;
const made = new Computer();
await test('set up a vault', async () => {
  const [shown, done] = await made.run({do: 'create'}, {do: 'finish', typed: 'right'});
  need(shown.ok && done.ok, fail(shown.ok ? done : shown));
  need(done.state === 'open', 'the vault must be open after setup');
  need(shown.halves?.length === 2 && typeof shown.vault === 'string', 'setup must show two recovery halves and the vault ID');
  made.halves = shown.halves; made.vault = un(shown.vault); made.keys = shown.keys;
  const v = made.open(), record = v.record;
  need(made.register.readBigUInt64BE(0) === 1n && v.items.size === 0, 'a new vault starts at slot 1 without items');
  ready = made; seen = shown.keys; owner = record;
});
await test('show every approval and recovery key', () => {
  need(ready, 'setup must work first');
  allShown(seen, owner);
});
for (const [typed, what] of [['wrong half', 'a recovery half is mistyped'], ['wrong key', 'an approval or recovery key is mistyped'], ['missing key', 'an approval or recovery key was not confirmed']])
  await test('do not finish setup when ' + what, async () => {
    const c = new Computer(), [shown, done] = await c.run({do: 'create'}, {do: 'finish', typed});
    need(shown.ok, fail(shown));
    need(!done.ok && done.state !== 'open', 'setup finished');
    need(!c.register, 'the vault was put in storage');
  });

const stage = f => async () => { need(ready, 'setup must work first'); await f(new Computer(ready)); };
await test('add a login and find it again after a restart', stage(async c => {
  good(await c.run(unlock, bank));
  const [r] = good(await c.run(unlock));
  need(r.state === 'open' && r.items.includes('bank'), 'the login is gone after a restart');
  need(c.open().items.has('bank'), 'the login is not in storage');
  ready = c;
}));
const app = f => async () => { need(ready?.open().items.has('bank'), 'setup and adding must work first'); await f(new Computer(ready)); };

await test('a wrong password opens nothing', app(async c => {
  const [r] = await c.run({do: 'unlock', password: 'not the password 8'});
  need(!r.ok && r.state === 'locked', 'the vault opened');
}));
await test('missing hardware never switches an enrolled device to software', app(async c => {
  const enrolled = c.deviceSecret, before = c.register;
  c.deviceSecret = null;
  const [r] = await c.run(unlock);
  need(!r.ok && r.state === 'locked' && !r.saving && !r.softwareWarning, 'missing hardware must leave the device locked without offering a downgrade');
  need(c.register.equals(before), 'storage changed while the key was missing');
  c.deviceSecret = enrolled;
  const [again] = good(await c.run(unlock));
  need(again.state === 'open' && again.items.includes('bank'), 'the original hardware no longer works');
}));
await test('software storage requires consent and still needs the password after restart', async () => {
  const c = new Computer();
  c.deviceSecret = null;
  const [no] = await c.run({do: 'create', acceptSoftware: false});
  need(!no.ok && no.state !== 'open' && !no.saving && !c.register, 'setup proceeded without consent');
  if (no.unsupported) throw new NotBuilt('software device secrets');
  need(no.softwareWarning === true, 'setup skipped the software storage warning');
  const [shown, done] = good(await c.run({do: 'create', acceptSoftware: true}, {do: 'finish', typed: 'right'}, bank));
  need(shown.softwareWarning === true && done.state === 'open', 'setup must warn again before acceptance');
  c.halves = shown.halves; c.vault = un(shown.vault);
  need(c.open().items.has('bank'), 'software setup did not produce a readable vault');
  const [wrong] = await c.run({do: 'unlock', password: 'wrong password'});
  need(!wrong.ok && wrong.state === 'locked', 'a software secret alone opened the vault');
  const [again] = good(await c.run(unlock));
  need(again.state === 'open' && again.items.includes('bank') && !again.softwareWarning, 'the software enrollment did not survive a restart');
});
await test('the right password cannot replace the enrolled device secret', app(async c => {
  const enrolled = c.deviceSecret;
  c.deviceSecret = b64(randomBytes(32));
  chips.push(c.deviceSecret);
  const [r] = await c.run(unlock);
  need(!r.ok && r.state === 'locked', 'the vault opened with a different device secret');
  c.deviceSecret = enrolled;
  const [again] = good(await c.run(unlock));
  need(again.state === 'open' && again.items.includes('bank'), 'the enrolled device can no longer open the vault');
}));
function checkFiles(c) {
  const root = R.joinKit(1, ...c.halves), forms = [root, un(c.deviceSecret), Buffer.from(password), Buffer.from(SECRET), Buffer.from(DRAFT)].flatMap(x => [x, b64(x), hex(x)]).map(x => Buffer.from(x));
  const look = d => { for (const e of readdirSync(d, {withFileTypes: true})) { const p = join(d, e.name); if (e.isDirectory()) look(p); else if (e.isFile()) need(!forms.some(x => readFileSync(p).includes(x)), 'a secret is readable in ' + p.slice(c.dir.length + 1)); } };
  look(c.dir);
}
await test('no secret in plain sight in any file', app(checkFiles));

await test('read offline, keep drafts through a restart and sync them once', app(async c => {
  const show = {do: 'show', name: 'bank', times: 1}, before = c.openings();
  await withoutStorage(c.at('storage'), async () => {
    const [opened, read, edit, added, locked, refused] = await c.run(unlock, show,
      {do: 'edit', name: 'bank', set: {password: DRAFT}}, add('shop'), {do: 'lock'}, show);
    if (opened.unsupported) throw new NotBuilt('offline reading');
    need(opened.ok && opened.offline === true && !opened.saving && read.ok && read.password === SECRET, 'cannot read the verified copy offline');
    if (edit.unsupported || added.unsupported) throw new NotBuilt('offline drafts');
    for (const r of [edit, added]) need(!r.ok && !r.saving && r.pending === true, 'a draft must be marked pending and never reported as committed');
    need(locked.state === 'locked' && !refused.ok && refused.password === undefined, 'a locked app gave out a draft');
    const [again, draft] = good(await c.run(unlock, show));
    need(again.pending === true && again.items.includes('shop') && draft.password === DRAFT, 'lost a draft on restart');
    checkFiles(c);
  });
  rmSync(c.at('cache'), {recursive: true}); mkdirSync(c.at('cache'));
  const [, saved] = good(await c.run(unlock, sync));
  need(saves(saved) && !saved.pending && !saved.offline, 'sync left a draft waiting');
  const v = c.open(), current = v.items.get('bank')?.get(5).find(x => x[1] === 1n && x[0] === 2n);
  need(current?.[3].toString() === DRAFT && v.items.has('shop'), 'the drafts did not reach storage');
  need(c.openings() === before + 2, 'lost or repeated an offline opening');
  const was = c.register;
  good(await c.run(unlock, sync));
  need(c.register.equals(was), 'a later sync repeated the save');
}));

// Locking. The app's own timers and refreshes run while the person does nothing.
await test('lock when the person does nothing', app(async c => {
  await c.run(unlock);
  need(Number.isInteger(c.lockSeconds) && c.lockSeconds > 0 && c.lockSeconds <= LONGEST, `lockSeconds must be a whole number up to ${LONGEST}`);
  const [, soon, late] = await c.run(unlock, {do: 'wait', seconds: Math.min(10, c.lockSeconds - 1)}, {do: 'wait', seconds: c.lockSeconds + 60});
  need(soon.state === 'open', 'the vault locked at once');
  need(late.state === 'locked', "the vault is still open. The app's own refreshes must not count as the person's activity");
}));
await test('give nothing out after locking', app(async c => {
  const [, locked, out, more] = await c.run(unlock, {do: 'lock'}, {do: 'show', name: 'bank', times: 1}, add('shop'));
  need(locked.state === 'locked', 'the vault did not lock');
  need(!out.ok && !more.ok, 'a locked vault still answered');
}));

// The cache is only a copy. Losing it must never lock anyone out.
const cached = c => { const out = [], walk = d => { for (const e of readdirSync(d, {withFileTypes: true})) e.isDirectory() ? walk(join(d, e.name)) : e.isFile() && out.push(join(d, e.name)); }; walk(c.at('cache')); return out; };
await test('unlock after the cache was lost', app(async c => {
  rmSync(c.at('cache'), {recursive: true}); mkdirSync(c.at('cache'));
  const [r, s] = await c.run(unlock, add('shop'));
  need(r.ok && r.state === 'open' && r.items.includes('bank'), 'storage has everything, but the vault does not open');
  need(s.ok, 'cannot save after the cache was lost');
}));
await test('unlock after files in the cache were damaged', app(async c => {
  for (const f of cached(c)) { const x = readFileSync(f); if (x.length) { x[x.length >> 1] ^= 1; writeFileSync(f, x); } }
  const [r] = await c.run(unlock, sync);
  need(r.ok && r.state === 'open' && r.items.includes('bank'), 'storage has everything, but the vault does not open');
}));
await test('open again when storage gives back a box that it held back', app(async c => {
  const boxes = join(c.base, 'boxes'), away = c.at('away');
  rmSync(c.at('cache'), {recursive: true}); mkdirSync(c.at('cache')); cpSync(boxes, away, {recursive: true}); rmSync(boxes, {recursive: true}); mkdirSync(boxes);
  const [r] = await c.run(unlock);
  need(r.state !== 'open' || !r.items.includes('bank'), 'the app opened a login that nobody has');
  rmSync(boxes, {recursive: true}); cpSync(away, boxes, {recursive: true});
  const [s] = await c.run(unlock);
  need(s.ok && s.items.includes('bank'), 'the vault stays closed although storage is honest again');
}));

// The slot in the register isn't signed, so only the history proves a rollback.
const slot = (n, x) => Buffer.concat([R.u64(n), x.subarray(8)]);
await test('a false slot does no lasting harm', app(async c => {
  const honest = c.register;
  c.register = slot(1n << 40n, honest);
  await c.run(unlock, sync);
  c.register = honest;
  const [, s, a] = await c.run(unlock, sync, add('shop'));
  need(s.ok && saves(s), 'saving stays off although the history is right. A slot is not proof of a rollback');
  need(a.ok && a.items.includes('shop'), 'a save fails after storage once gave a false slot');
  need(c.open().items.has('shop'), 'the new login is not in storage');
}));
await test('stop saving on a real rollback, and go on when it is over', app(async c => {
  const old = c.register;
  good(await c.run(unlock, add('shop')));
  const newest = c.register, false_ = slot(newest.readBigUInt64BE(0) + 5n, old);
  c.register = false_;
  const [, s, a] = await c.run(unlock, sync, add('late'));
  need(!s.ok && !s.saving, 'an old version in a new slot was accepted');
  need(s.state !== 'open' || s.items.includes('shop'), 'the last good version was given up');
  need(!a.ok && !a.pending && c.register.equals(false_), 'the app saved or queued a change on top of a rollback');
  c.register = newest;
  const [, t, b] = await c.run(unlock, sync, add('late'));
  need(t.ok && saves(t) && b.ok, 'saving stays off although storage is honest again');
}));
await test('never make a missing register again', app(async c => {
  rmSync(c.file);
  const [, s, a] = await c.run(unlock, sync, add('shop'));
  need(!s.ok && !a.ok && !a.pending && !s.saving, 'the app did not notice that the register is gone');
  need(!c.register, 'the app made the register again');
}));

// A page of the activity log has one size. Openings may have to wait for the
// next save, but they must not get lost or stop a save.
const busy = 400, everything = {do: 'edit', name: 'bank', set: {name: 'My bank', host: 'new.example', username: 'kim', password: 'Another-made-up-32', note: 'made up'}};
await test(`save after ${busy} openings and lose none of them`, app(async c => {
  const had = c.openings(), rs = await c.run(unlock, {do: 'show', name: 'bank', times: busy}, everything);
  need(rs[1].ok, 'showing a login failed');
  need(rs[2].ok, 'the save failed: ' + fail(rs[2]));
  need(rs[2].items.includes('My bank'), 'the change is missing');
  need(c.log().some(e => e[1] === 10n), 'the change is not in the log');
  for (let i = 0; i < 6; i++) good(await c.run(unlock, add('more' + i)));
  const n = c.openings() - had;
  need(n === busy, `${n} of ${busy} openings are in the log after more saves`);
}));

// The vault locks, or the app stops, after storage took a save and before the
// app hears about it.
const shows = {do: 'show', name: 'bank', times: 3};
const once = c => need(c.open().items.has('shop'), 'the new login is missing from storage');
await test('tell the truth when the vault locks during a save', app(async c => {
  const had = c.openings(), before = c.register, [, , cut] = await c.run(unlock, shows, {do: 'lock-during', step: add('shop')});
  need(cut.state === 'locked', 'the vault did not lock');
  need(!c.register.equals(before), 'the adapter must let the save reach storage before it locks the vault');
  once(c);
  need(cut.ok, 'the save is in storage, but the person was told: ' + String(cut.why ?? 'no reason given').slice(0, 160));
  good(await c.run(unlock, sync, add('later')));
  const n = c.openings() - had;
  need(n === 3, `3 openings happened, and the log shows ${n}`);
}));
await test('go on after the app stopped during a save', app(async c => {
  const had = c.openings(), before = c.register;
  await c.run(unlock, shows, {do: 'stop-during', step: add('shop')});
  need(!c.register.equals(before), 'the adapter must let the save reach storage before it stops the app');
  const [r, s, a] = await c.run(unlock, sync, add('later'));
  need(r.ok && s.ok && a.ok && a.items.filter(x => x === 'shop').length === 1, 'the app does not go on, or the login is there twice');
  once(c);
  const n = c.openings() - had;
  need(n === 3, `3 openings happened, and the log shows ${n}`);
}));

// Files. The sizes stand around the limit of one piece.
const papers = [['empty.txt', 0], ['one piece.bin', R.ROOM], ['two pieces.bin', R.ROOM + 1]].map(([file, size]) => ({file, data: b64(randomBytes(size))}));
const attach = p => ({do: 'attach', name: 'bank', ...p}), openFile = p => ({do: 'open-file', name: 'bank', file: p.file});
let withFiles;
const built = r => { if (r.unsupported === true) throw new NotBuilt('files'); return r; };
const filesOf = v => v.items.get('bank').get(9) ?? [];
await test('attach files and get them back after the cache was lost', app(async c => {
  const [, first] = await c.run(unlock, attach(papers[0]));
  need(built(first).ok, fail(first));
  good(await c.run(unlock, ...papers.slice(1).map(attach)));
  rmSync(c.at('cache'), {recursive: true}); mkdirSync(c.at('cache'));
  const [, ...got] = good(await c.run(unlock, ...papers.map(openFile)));
  papers.forEach((p, i) => need(got[i].data === p.data, p.file + ' came back changed'));
  const v = c.open(), list = filesOf(v);
  for (const p of papers) {
    const f = list.find(x => x[1] === p.file);
    need(f && b64(R.readFile(f, c.vault, v.store)) === p.data, p.file + ' is not in storage as the format says');
  }
  need(new Set(list.flatMap(f => [hex(f[0]), hex(f[3])])).size === 2 * papers.length, 'two files share an ID or a key');
  withFiles = c;
}));
await test('give out nothing of a file that was damaged', async () => {
  if (results.some(r => r.missing === 'files')) throw new NotBuilt('files');
  need(withFiles, 'attaching files must work first');
  const c = new Computer(withFiles), f = filesOf(c.open()).find(x => x[1] === papers[2].file), address = hex(f[4][1]);
  const box = join(c.base, 'boxes', address.slice(0, 2), address), x = readFileSync(box);
  rmSync(c.at('cache'), {recursive: true}); mkdirSync(c.at('cache'));
  const bad = Buffer.from(x); bad[bad.length >> 1] ^= 1; writeFileSync(box, bad);
  const [r, o] = await c.run(unlock, openFile(papers[2]));
  need(r.ok && r.items.includes('bank'), 'one damaged file closed the whole vault');
  need(!o.ok && !o.data, 'a damaged file was given out');
  writeFileSync(box, x);
  good(await c.run(unlock, openFile(papers[2])));
});

// Every computer is gone. The sheets, the card and storage are left.
let old, next;
const lostAll = f => async () => { need(ready?.open().items.has('bank'), 'setup and adding must work first'); await f(withFiles ?? ready); };
const same = (c, x) => need(c.register.equals(x), 'storage was changed');
const wrongHalf = ([a, b]) => { const i = a.length >> 1, at = /[0-9A-Z]/i.test(a[i]) ? i : i + 1; return [a.slice(0, at) + (a[at] === '7' ? '8' : '7') + a.slice(at + 1), b]; };
await test('restore the vault on a new computer from the sheets', lostAll(async from => {
  old = new Computer(from); good(await old.run(unlock, shows, add('newest')));
  const c = old.replacement(), before = old.open(), tip = c.register.subarray(8), had = c.openings();
  const [shown, done] = await c.run(c.sheets(), {do: 'finish', typed: 'right'});
  need(shown.ok && done.ok, fail(shown.ok ? done : shown));
  need(done.state === 'open' && done.saving && ['bank', 'newest'].every(x => done.items.includes(x)), 'the vault is not open with all its items');
  need(shown.halves?.length === 2 && !shown.halves.some(x => old.halves.includes(x)), 'restoring must show two new recovery halves');
  Object.assign(c, {halves: shown.halves, keys: shown.keys});
  const v = c.open();
  R.follow({root: before.root, newRoot: v.root, vault: c.vault, accepted: {tip, record: R.follow({root: before.root, vault: c.vault, tip, store: before.store}).raw}, tip: c.register.subarray(8), store: v.store});
  allShown(shown.keys, v.record);
  need(v.record.get(12).length === 1 && before.record.get(12).every(x => R.listed(v.record.get(13), x)), 'an older computer may still save');
  const text = x => JSON.stringify([...x.items].map(([n, i]) => [b64(i.get(1)), n, i.get(4), i.get(5)?.map(y => [Number(y[0]), Number(y[1]), y[2], b64(y[3])])]).sort());
  need(text(before) === text(v), 'an item was lost or changed');
  need(c.openings() === had, 'openings are missing from the log after restoring');
  next = c;
}));
const restored = f => async () => { need(next, 'restoring must work first'); await f(new Computer(next)); };
await test('keep every file when restoring, with new keys', restored(async c => {
  if (!withFiles) throw new NotBuilt('files');
  const [, ...got] = good(await c.run(unlock, ...papers.map(openFile)));
  papers.forEach((p, i) => need(got[i].data === p.data, p.file + ' came back changed'));
  const was = filesOf(old.open()).flatMap(f => [hex(f[0]), hex(f[3])]);
  need(!filesOf(c.open()).some(f => was.includes(hex(f[0])) || was.includes(hex(f[3]))), 'a file kept its old ID or key');
}));
await test('use the restored vault after a restart', restored(async c => {
  const [, a] = good(await c.run(unlock, add('after')));
  need(a.items.includes('bank') && c.open().items.has('after'), 'the new login is not in storage');
}));
await test('stop an older computer after the vault was restored', restored(async c => {
  const o = new Computer(old), now_ = c.register;
  rmSync(o.at('storage'), {recursive: true}); cpSync(c.at('storage'), o.at('storage'), {recursive: true});
  const [, s, a] = await o.run(unlock, sync, add('late'));
  need(!s.ok && !s.saving && !a.ok, 'an older computer did not notice that it was replaced');
  same(o, now_);
}));
await test('restore a second time, from the new sheets', restored(async c => {
  const d = c.replacement(), [shown, done] = await d.run(d.sheets(), {do: 'finish', typed: 'right'});
  need(shown.ok && done.ok, 'a vault that was restored once cannot be restored again. ' + fail(shown.ok ? done : shown));
  d.halves = shown.halves;
  need(d.open().items.has('bank'), 'an item was lost');
}));
await test('refuse the sheets that were replaced', restored(async c => {
  const d = c.replacement(), was = d.register;
  Object.assign(d, {halves: old.halves, keys: old.keys});
  const [r, done] = await d.run(d.sheets(), {do: 'finish', typed: 'right'});
  need(!r.ok && !done.ok && done.state !== 'open', 'old sheets restored a newer vault');
  same(d, was);
}));
await test('restore nothing when a line of the old sheets is mistyped', lostAll(async from => {
  const flip = k => { const x = un(k.seed); x[9] ^= 1; return {...k, seed: b64(x)}; };
  const wrong = [{halves: wrongHalf(from.halves)}, ...from.keys.flatMap((k, i) => k.seed ? [{keys: from.keys.map((y, j) => i === j ? flip(y) : y)}] : [])];
  for (const more of wrong) {
    const c = from.replacement(), was = c.register, [r, done] = await c.run(c.sheets(more), {do: 'finish', typed: 'right'});
    need(!r.ok && !done.ok && done.state !== 'open', more.halves ? 'a mistyped half was accepted' : 'a mistyped key was accepted');
    same(c, was);
  }
}));
await test('change nothing until the new sheets were checked', lostAll(async from => {
  for (const typed of ['wrong half', 'wrong key', 'missing key']) {
    const c = from.replacement(), was = c.register, [r, done] = await c.run(c.sheets(), {do: 'finish', typed});
    need(r.ok, fail(r));
    need(!done.ok && done.state !== 'open', 'restoring finished with a ' + typed);
    same(c, was);
  }
}));
async function blockedRecovery(c) {
  const was = c.register;
  const [shown, done] = await c.run(c.sheets(), {do: 'finish', typed: 'right'});
  need(!shown.ok && !shown.halves && !shown.keys, 'offered replacement sheets with an incomplete source');
  need(!done.ok && !shown.saving && !done.saving, 'allowed saving after incomplete recovery');
  same(c, was);
}
await test('do not drop an item that storage lost', lostAll(async from => {
  const c = from.replacement(), v = c.open(), book = v.cover.get(3)[0], root = v.root, locker = R.kdf(root, 'locker', R.cat(c.vault, book.get(1)), 32);
  const entries = R.openBox(R.KIND.book, R.kdf(locker, 'book', R.cat(c.vault, book.get(1)), 32), c.vault, book.get(1), book.get(3)[1], un(v.store[hex(book.get(3)[0])])).get(2);
  const address = hex(entries.find(e => e.get(2) === 'bank').get(5)[0]);
  rmSync(join(c.base, 'boxes', address.slice(0, 2), address));
  await blockedRecovery(c);
}));
await test('stop on a missing activity page', lostAll(async from => {
  const c = from.replacement(), address = hex(c.open().cover.get(6)[0][2]);
  rmSync(join(c.base, 'boxes', address.slice(0, 2), address));
  await blockedRecovery(c);
}));
await test('retry recovery only after a verified file piece is restored', lostAll(async () => {
  if (!withFiles) throw new NotBuilt('files');
  const c = withFiles.replacement(), file = filesOf(c.open()).find(f => f[1] === papers[2].file);
  const address = hex(file[4][1]), path = join(c.base, 'boxes', address.slice(0, 2), address);
  const copy = readFileSync(path), bad = Buffer.from(copy);
  rmSync(path);
  await blockedRecovery(c);
  bad[bad.length - 1] ^= 1;
  writeFileSync(path, bad);
  await blockedRecovery(c);
  writeFileSync(path, copy);
  const [shown] = good(await c.run(c.sheets(), {do: 'finish', typed: 'right'}));
  c.halves = shown.halves;
  const v = c.open(), restoredFile = filesOf(v).find(f => f[1] === file[1]);
  need(restoredFile && b64(R.readFile(restoredFile, c.vault, v.store)) === papers[2].data,
    'the repaired file did not survive recovery');
}));

rmSync(work, {recursive: true, force: true});
finish('App', results, [
  'Time was made up, and the adapter ran the timers. Also leave the real app open and untouched until it should lock, and look.',
  'What a person really sees was not tested. Go through setup on screen, copy only what it shows, and compare it with the test.',
  'Not tested: the clipboard, and restoring while another computer saves. test-team.mjs tests several devices.',
  'Passing does NOT mean that the app is secure. Use made-up data only until a person who knows security has reviewed it.'], data);

