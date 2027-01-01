// Tests an app on several devices that share one vault: adding a device, saves
// at the same time, conflicts, the trash, shutting a device out, and a second
// store. A person with two computers, a family and a team all work this way.
//   node test-team.mjs [--data format.json] -- <program> [arguments]
// Needs OpenSSL 3.5 or newer. Set OPENSSL to choose the binary.
import {cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {randomBytes} from 'node:crypto';
import {NotBuilt, ask, b64, findData, finish, loadReader, need, options, sha384, suite, un, withoutStorage} from './common.mjs';

const {flags, command} = options(process.argv.slice(2));
if (!command.length) { console.error('usage: node test-team.mjs [--data format.json] -- <program> [arguments]'); process.exit(2); }
const data = findData(flags.data), R = await loadReader(data), {test, results} = suite(), hex = x => x.toString('hex');
const work = mkdtempSync(join(tmpdir(), 'vault-team-')), storage = join(work, 'storage'), secrets = [];
let now = 1788000000, count = 0, vault, kit, keys;
mkdirSync(storage);

class Device {
  constructor(name) {
    Object.assign(this, {name, dir: join(work, String(++count)), password: 'made-up password of ' + name, deviceSecret: b64(randomBytes(32))});
    for (const x of ['state', 'cache']) mkdirSync(join(this.dir, x), {recursive: true});
    secrets.push(this.password, this.deviceSecret);
  }
  // Starts the app on this device, does the steps in order and stops it.
  async run(...steps) {
    now += 60;
    const a = await ask(command, {op: 'app', state: join(this.dir, 'state'), cache: join(this.dir, 'cache'), storage, password: this.password, deviceSecret: this.deviceSecret, now: String(now), steps}, {timeout: 240000, secrets});
    need(Array.isArray(a.results) && a.results.length === steps.length, 'the answer needs one result for each step');
    for (const r of a.results) { if (r.unsupported === true) throw new NotBuilt(this.part ?? 'several devices'); need(typeof r.ok === 'boolean' && typeof r.saving === 'boolean' && (r.state === 'open') === Array.isArray(r.items), 'each result needs ok, state, saving, and items while open'); }
    return a.results;
  }
}
const fail = r => 'failed: ' + String(r.why ?? 'no reason given').slice(0, 160), good = rs => { for (const r of rs) need(r.ok, fail(r)); return rs; };
const place = () => { const d = join(storage, 'vaults-1'), xs = readdirSync(d).filter(x => /^[0-9a-f]{64}$/.test(x)); need(xs.length === 1, 'storage needs exactly one register'); return join(d, xs[0]); };
const register = () => readFileSync(join(place(), 'register'));
// Opens what is in storage with the project's own reader, from the kit alone.
function open(halves = kit, from = place()) {
  const store = new Proxy({}, {get: (_, d) => { const p = join(from, 'boxes', String(d).slice(0, 2), String(d)); return existsSync(p) ? b64(readFileSync(p)) : undefined; }}), root = R.joinKit(1, ...halves), x = {root, vault, store, tip: register().subarray(8)};
  return {...R.readVault(x), root, store};
}
const names = v => v.record.get(12).map(id => v.control.get(1).find(d => R.same(d.get(1), id)).get(2)).sort().join();
const secret = (v, name) => v.items.get(name)?.get(5).find(x => x[1] === 1n && x[0] === 2n)?.[3].toString();
const unlock = {do: 'unlock'}, sync = {do: 'sync'}, add = (name, password = 'Made-up-' + name) => ({do: 'add', name, host: name + '.example', username: 'sam', password}), show = name => ({do: 'show', name, times: 1});

// Passes messages between two devices until both are done.
async function pair(owner, fresh, {approvals = keys, change = (m => m), more} = {}) {
  let [r] = await fresh.run({do: 'join', name: fresh.name}), other = false, messages = 0; need(r.ok, fail(r));
  let first = true, joined = false;
  while (!joined) {
    need(++messages < 12, 'the two devices never finished');
    need(typeof r.message === 'string' && r.message, 'a step before the end needs a message for the other device');
    const m = change(r.message, messages), side = other ? fresh : owner;
    r = side === owner ? (await owner.run(unlock, first ? {do: 'add-device', message: m, keys: approvals, ...more} : {do: 'continue', message: m})).at(-1) : (await fresh.run({do: 'continue', message: m})).at(-1);
    if (!r.ok) return {r, side, messages};
    if (side === owner) first = false;
    joined = side === fresh && r.done === true; other = !other;
  }
  return {r, messages};
}
const A = new Device('Anna laptop'), B = new Device('Ben phone'), C = new Device('Cleo tablet');
let ready = false, two = false, three = false;
await test('set up a vault on the first device', async () => {
  const [shown, done] = good(await A.run({do: 'create'}, {do: 'finish', typed: 'right'}, add('bank'))); need(done.state === 'open', 'the vault must be open');
  vault = un(shown.vault); kit = shown.halves; keys = shown.keys; need(open().items.has('bank'), 'the login is not in storage'); ready = true;
});
const step = (when, f) => async () => { need(ready, 'setup must work first'); if (when() !== true) { if (results.some(r => r.missing)) throw new NotBuilt('several devices'); throw new Error(when()); } await f(); };
const always = () => true, both = () => two || 'adding a device must work first', all = () => three || 'adding a third device must work first';
await test('nobody joins without the right approval keys', step(always, async () => {
  const x = new Device('Stranger'), was = register(), wrong = keys.map(k => k.seed ? {...k, seed: b64(randomBytes(32))} : k), {r} = await pair(A, x, {approvals: wrong});
  need(!r.ok, 'a device was added with wrong keys'); need(register().equals(was), 'storage was changed');
}));
await test('add a second device', step(always, async () => {
  const {r} = await pair(A, B); need(r.ok, fail(r)); need(r.state === 'open' && r.items.includes('bank'), 'the new device does not show the vault');
  const v = open(); need(v.record.get(12).length === 2 && names(v).includes('Ben phone'), 'the new device is not in the vault');
  two = true;
}));
await test('the new device works after a restart, with its own password', step(both, async () => {
  const [, r] = good(await B.run(unlock, add('shop'))); need(r.items.includes('bank'), 'an item is missing');
  const [, s] = good(await A.run(unlock, sync)); need(s.items.includes('shop'), 'the first device does not see the new login');
  const [w] = await B.run({do: 'unlock', password: A.password}); need(!w.ok && w.state !== 'open', "another person's password opened this device");
  const v = open(); need(v.cover.get(6).length === 2, 'each device needs its own activity log');
}));
await test('list the devices by name', step(both, async () => { const [, r] = good(await A.run(unlock, {do: 'devices'})); need(Array.isArray(r.devices) && r.devices.length === 2 && r.devices.includes('Ben phone'), 'a device is missing from the list'); }));
await test('a message to one device is useless to another', step(both, async () => {
  const was = names(open()), x = new Device('Eve one'), y = new Device('Eve two'), [mine] = await y.run({do: 'join', name: 'Eve two'}); need(mine.ok, fail(mine));
  let [r] = await x.run({do: 'join', name: 'Eve one'}); [, r] = await A.run(unlock, {do: 'add-device', message: r.message, keys}); need(r.ok, fail(r));
  // Eve two gets every message that was meant for Eve one.
  const [s] = await y.run({do: 'continue', message: r.message}); need(!s.done && s.state !== 'open', 'another device took the place');
  if (s.ok && s.message) { const [, t] = await A.run(unlock, {do: 'continue', message: s.message}); need(!t.ok, 'another device was added'); }
  need(names(open()) === was, 'a device was added that nobody approved');
}));
await test('add a third device', step(both, async () => { const {r} = await pair(A, C); need(r.ok, fail(r)); need(['bank', 'shop'].every(x => r.items.includes(x)), 'an item is missing'); need(open().record.get(12).length === 3, 'the vault needs three devices'); three = true; }));

await test('lose nothing when three devices save at once', step(all, async () => {
  const want = [A, B, C].map((d, i) => [d, [0, 1, 2].map(n => `at-once-${i}-${n}`)]), before = open().items.size;
  const rs = await Promise.all(want.map(([d, xs]) => d.run(unlock, ...xs.map(x => add(x))))), v = open();
  rs.forEach((r, i) => r.slice(1).forEach((x, n) => { const there = v.items.has(want[i][1][n]); need(x.ok === there, x.ok ? 'a login that was saved is gone' : 'a login is there, but the person was told that it failed'); need(x.ok, 'try again when another device was first: ' + fail(x)); }));
  need(v.items.size === before + 9, 'a login is there twice');
}));
// One person has an item open. Meanwhile another device changes it.
async function meanwhile(name, change) {
  const pause = join(work, 'pause' + ++count), edit = B.run(unlock, {do: 'edit', name, set: {password: 'Bens-made-up-2'}, pause});
  let over = false; edit.then(() => { over = true; }, () => { over = true; });
  for (let i = 0; !existsSync(pause + '.ready'); i++) { if (over) break; need(i < 1200, 'the adapter never wrote the .ready file'); await new Promise(f => setTimeout(f, 50)); }
  try { if (!over) good(await A.run(unlock, change)); } finally { writeFileSync(pause + '.go', ''); }
  const r = (await edit).at(-1); need(!over || !r.ok, 'the adapter must wait for the .go file'); return r;
}
await test('show both versions when two people change one item', step(all, async () => {
  const r = await meanwhile('bank', {do: 'edit', name: 'bank', set: {password: 'Annas-made-up-1'}});
  need(secret(open(), 'bank') === 'Annas-made-up-1', "the other person's change was overwritten without asking");
  need(!r.ok && r.conflict === true, 'the second person must be told, with "conflict": true');
}));
await test('do not bring back an item that someone else deleted', step(all, async () => {
  const r = await meanwhile('shop', {do: 'delete', name: 'shop'}); need(!r.ok && r.conflict === true, 'the person must be told, with "conflict": true'); need(!open().items.has('shop'), 'the item came back');
}));
await test('take an item back from the trash on another device', step(all, async () => {
  const [, r] = good(await C.run(unlock, {do: 'restore-item', name: 'shop'})); need(r.items.includes('shop'), 'the item is not back');
  const v = open(); need(secret(v, 'shop') === 'Made-up-shop' && !v.control.get(8).length, 'the item came back changed, or it is still in the trash');
}));

await test('an offline deletion cannot erase a newer password', step(all, async () => {
  good(await B.run(unlock, add('travel')));
  B.part = 'offline drafts';
  try {
    const [opened, del] = await withoutStorage(storage, () => B.run(unlock, {do: 'delete', name: 'travel'}));
    need(opened.ok && opened.offline === true && !del.ok && del.pending === true, 'the deletion was not kept as a draft');
    good(await A.run(unlock, {do: 'edit', name: 'travel', set: {password: 'Made-up-new-travel'}}));
    const was = register();
    for (let attempt = 0; attempt < 2; attempt++) {
      const [, r] = await B.run(unlock, sync);
      need(!r.ok && r.conflict === true && r.pending === true, 'the conflict was lost or hidden');
      need(register().equals(was) && secret(open(), 'travel') === 'Made-up-new-travel', 'the newer password was lost');
    }
  } finally { delete B.part; }
}));

let oldKit, oldB;
await test('do not shut a device out until the new sheets were checked', step(all, async () => {
  const was = register(), [, shown, done] = await A.run(unlock, {do: 'remove-device', name: B.name, keys}, {do: 'finish', typed: 'wrong half'}); need(shown.ok, fail(shown)); need(!done.ok && register().equals(was), 'the change was made with a mistyped half');
}));
await test('shut a device out with a new root', step(all, async () => {
  oldB = new Device('copy'); cpSync(join(B.dir, 'state'), join(oldB.dir, 'state'), {recursive: true}); Object.assign(oldB, {password: B.password, deviceSecret: B.deviceSecret});
  const before = open(), tip = register().subarray(8), record = R.follow({root: before.root, vault, tip, store: before.store}).raw;
  const [, shown, done, a] = await A.run(unlock, {do: 'remove-device', name: B.name, keys}, {do: 'finish', typed: 'right'}, add('after')); need(shown.ok && done.ok && a.ok, fail([shown, done, a].find(x => !x.ok) ?? shown));
  need(shown.halves?.length === 2 && !shown.halves.some(x => kit.includes(x)), 'a new root needs a new recovery kit');
  oldKit = kit; kit = shown.halves; keys = shown.keys; const v = open(); need(!R.same(v.root, before.root), 'the root is still the old one, so the device can go on reading');
  R.follow({root: before.root, newRoot: v.root, vault, store: v.store, tip: register().subarray(8), accepted: {tip, record}});
  need(v.record.get(12).length === 2 && !names(v).includes(B.name) && v.record.get(13).length === 1, 'the device may still save'); need([...before.entries].every(([id, e]) => v.items.byId(id)?.name === e.get(2)), 'an item was lost');
}));
const shut = () => oldKit ? true : 'shutting a device out must work first';
await test('the device that was shut out notices, and gets nothing new', step(shut, async () => {
  const was = register(), rs = await B.run(unlock, sync, add('late')), [, s, a] = rs; need(!s.ok && !s.saving && !a.ok, 'it still works'); need(!rs.some(r => r.items?.includes('after')), 'it can read what was saved later'); need(register().equals(was), 'it changed storage');
}));
await test('the other device goes on without pairing again', step(shut, async () => {
  const [, s, a] = await C.run(unlock, sync, add('cleo-again')); need(s.ok && s.items.includes('after') && s.items.includes('bank'), 'it did not get the new root: ' + fail(s)); need(a.ok && open().items.has('cleo-again'), 'it cannot save');
  need(good(await C.run(unlock))[0].items.includes('after'), 'it forgot the new root after a restart');
}));
await test('the old recovery kit no longer opens the vault', step(shut, () => { let v; try { v = open(oldKit); } catch { return; } need(!v, 'the old kit still opens it'); }));
await test('the old device cannot be added again', step(shut, async () => {
  const [r] = await oldB.run(unlock); need(!r.ok || !r.saving, 'a copy of the old device still saves');
}));

// A second store. Its boxes alone must be enough to open the vault.
const second = join(work, 'second store'), other = () => join(second, 'vaults-1', place().split('/').at(-1)), boxes = d => readdirSync(join(d, 'boxes'), {recursive: true}).filter(x => /[0-9a-f]{96}$/.test(x)).map(x => join(d, 'boxes', x));
const fits = d => boxes(d).every(p => hex(sha384(readFileSync(p))) === p.slice(-96)), bothOpen = name => { for (const d of [place(), other()]) { let v; try { v = open(kit, d); } catch (e) { throw new Error(`the ${d === place() ? 'first' : 'second'} store alone does not open the vault: ` + e.message); } need(v.items.has(name), 'a store lacks the newest save'); } };
let stores = false; const with2 = f => step(shut, async () => { if (!stores) { if (results.some(r => r.missing === 'several stores')) throw new NotBuilt('several stores'); throw new Error('adding a store must work first'); } await f(); });
const offline = f => withoutStorage(second, f);
const fresh = d => { rmSync(join(d.dir, 'cache'), {recursive: true, force: true}); mkdirSync(join(d.dir, 'cache')); };
await test('do not add a store without the right approval keys', step(shut, async () => {
  A.part = C.part = 'several stores'; mkdirSync(second); const was = open().record.get(14), wrong = keys.map(k => k.seed ? {...k, seed: b64(randomBytes(32))} : k), [, r] = await A.run(unlock, {do: 'add-store', folder: second, copies: 2, keys: wrong});
  need(!r.ok && R.same(R.encode(open().record.get(14)), R.encode(was)), 'the store was added');
}));
await test('add a second store that holds everything', step(shut, async () => {
  if (results.at(-1).missing) throw new NotBuilt('several stores');
  const [, r] = good(await A.run(unlock, {do: 'add-store', folder: second, copies: 2, keys})), v = open(), [copies, ids] = v.record.get(14), at = R.placesOf(v.control); need(r.ok && copies === 2n && ids.length === 2, 'the vault does not ask for two copies');
  need(at.filter(x => x.get(2) === 2n && x.get(4).includes(second)).length === 1, 'the new store is listed twice, perhaps from the attempt that was refused'); need(ids.every(id => at.some(x => R.same(x.get(1), id) && x.get(2) === 2n)) && at.some(x => x.get(2) === 1n) && at.some(x => x.get(4).includes(second)), 'the list of places must name the register and both stores'); bothOpen('after'); stores = true;
}));
await test('another device finds the new store by itself', with2(async () => { good(await C.run(unlock, sync, add('in-both'))); bothOpen('in-both'); }));
await test('one store loses every box, and nothing is lost', with2(async () => {
  for (const p of boxes(place())) rmSync(p); fresh(A); const [a, s] = good(await A.run(unlock, show('in-both'))); need(a.items.includes('bank') && s.password === 'Made-up-in-both', 'the vault did not open from the second store');
  const [, r] = good(await A.run(unlock, {do: 'check-stores'})); need(r.repaired > 0 && r.lost === 0, 'repaired must count the boxes that were put back, and nothing is lost'); bothOpen('in-both');
}));
await test('one store damages every box, and the copies are repaired', with2(async () => {
  for (const p of boxes(other())) { const x = readFileSync(p); x[x.length >> 1] ^= 1; writeFileSync(p, x); }
  const [, r] = good(await A.run(unlock, {do: 'check-stores'})); need(r.repaired > 0 && r.lost === 0, 'the damaged copies were not repaired'); bothOpen('in-both'); need(fits(other()), 'a damaged box is still there');
}));
await test('do not save with fewer copies than the owner asked for', with2(async () => {
  const was = register(), [, r] = await offline(() => A.run(unlock, add('one-copy'))); need(!r.ok && register().equals(was), 'it was saved with one copy');
}));
await test('a store that does not answer is not a loss', with2(async () => {
  const [, r] = await offline(() => A.run(unlock, {do: 'check-stores'})); need(r.lost === 0 && Array.isArray(r.unreachable) && r.unreachable.some(x => x.includes(second)), 'name the store that did not answer in unreachable, and report no loss');
}));
await test('go on with one copy after the owner approves it, and catch up later', with2(async () => {
  const [, low] = good(await A.run(unlock, {do: 'set-copies', copies: 1, keys})); need(low.ok && open().record.get(14)[0] === 1n, 'one copy must be enough now');
  const [, r] = await offline(() => A.run(unlock, add('while-away'))); need(r.ok && open().items.has('while-away'), 'one copy is enough, but it did not save: ' + fail(r)); need(r.behind?.some?.(x => x.includes(second)), 'say in behind which store missed the save');
  good(await A.run(unlock, {do: 'check-stores'})); bothOpen('while-away');
}));
await test('stop using a store', with2(async () => {
  const [, r] = good(await A.run(unlock, {do: 'remove-store', folder: second, keys})), left = boxes(other()).length; need(r.ok && open().record.get(14)[1].length === 1, 'the store is still in use');
  good(await C.run(unlock, sync, add('only-first'))); need(open().items.has('only-first') && boxes(other()).length === left, 'a removed store still gets boxes');
}));
const D = new Device('Hall screen'); let hall = false; D.part = 'read-only members';
await test('add a member who can only read', step(shut, async () => {
  const x = await A.run(unlock, {do: 'devices'}); need(Array.isArray(x[1].devices), 'devices must work first'); const {r} = await pair(A, D, {more: {reader: true}}); need(r.ok, fail(r)); const v = open(), id = v.control.get(1).find(d => d.get(2) === D.name)?.get(1);
  if (id && v.record.get(12).some(w => R.same(w, id))) throw new NotBuilt('read-only members'); need(id && R.readersOf(v.record).some(w => R.same(w, id)), 'it is not a reader in the owner record'); need(r.state === 'open' && r.saving === false && r.items.includes('bank'), 'it must open the vault and say that it can not save'); hall = true;
}));
const watching = f => step(shut, async () => { if (!hall) { if (results.some(r => r.missing === 'read-only members')) throw new NotBuilt('read-only members'); throw new Error('adding a reader must work first'); } await f(); });
await test('a reader sees every change and makes none', watching(async () => { good(await A.run(unlock, add('for-all'))); const was = register(), [, s, p, a] = await D.run(unlock, sync, show('for-all'), add('by-reader')); need(s.ok && p.password === 'Made-up-for-all', 'it does not see the change'); need(!a.ok && register().equals(was), 'a reader saved something'); }));
await test('a reader keeps up when another device is shut out', watching(async () => {
  const [, shown, done] = await A.run(unlock, {do: 'remove-device', name: C.name, keys}, {do: 'finish', typed: 'right'}); need(shown.ok && done.ok, fail([shown, done].find(x => !x.ok) ?? shown)); oldKit = kit; kit = shown.halves; keys = shown.keys; good(await A.run(unlock, add('later'))); const [, s, p] = await D.run(unlock, sync, show('later')); need(s.ok && s.saving === false && p.password === 'Made-up-later', 'the reader was lost at the change of root');
}));
await test('shut a reader out', watching(async () => {
  const [, shown, done] = await A.run(unlock, {do: 'remove-device', name: D.name, keys}, {do: 'finish', typed: 'right'}); need(shown.ok && done.ok, fail([shown, done].find(x => !x.ok) ?? shown)); oldKit = kit; kit = shown.halves; keys = shown.keys; good(await A.run(unlock, add('private-now'))); const rs = await D.run(unlock, sync); need(!rs.some(r => r.items?.includes('private-now')) && rs.at(-1).ok === false, 'it still sees new items');
}));
await test('no secret in plain sight on any device', step(shut, () => {
  const root = open().root, forms = [root, R.joinKit(1, ...oldKit), ...secrets.map(x => Buffer.from(x)), 'Made-up-bank', 'Annas-made-up-1', 'Made-up-after'].flatMap(x => { const y = Buffer.from(x); return [y, Buffer.from(b64(y)), Buffer.from(hex(y))]; });
  const look = d => { for (const e of readdirSync(d, {withFileTypes: true})) { const p = join(d, e.name); if (e.isDirectory()) look(p); else if (e.isFile()) { const x = readFileSync(p); need(!forms.some(f => x.includes(f)), 'a secret is readable in ' + p.slice(work.length + 1)); } } }; look(work);
}));
rmSync(work, {recursive: true, force: true});
finish('Several devices', results, [
  'The tester carried the pairing messages itself. In the real app the pairing secret goes only by camera or a trusted cable. Check that on two real devices.',
  'Not tested: a client that knows only one store and meets a vault that needs two copies. It must open it and refuse to save. Also stores that are slow, and logins for them.',
  'Not tested: what each person is told before joining, real networks, and phones that sleep. Try the app on two computers with the real storage.',
  'Passing does NOT mean that the app is secure. Use made-up data only until a person who knows security has reviewed it.'], data);
