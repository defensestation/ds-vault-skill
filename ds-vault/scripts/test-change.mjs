// Tests every change that needs approvals: adding and removing devices, a new
// root, recovery, approval keys, freezing, moving and extra locks. The program
// makes a change, and the project's own reader checks it.
//   node test-change.mjs [--data format.json] -- <program> [arguments]
// Needs OpenSSL 3.5 or newer. Set OPENSSL to choose the binary.
import {readFileSync} from 'node:fs';
import {randomBytes} from 'node:crypto';
import {NotBuilt, ask, b64, contentsOf, findData, finish, loadReader, need, options, saltOf, sha384, suite, un} from './common.mjs';

const {flags, command} = options(process.argv.slice(2));
if (!command.length) { console.error('usage: node test-change.mjs [--data format.json] -- <program> [arguments]'); process.exit(2); }
const data = findData(flags.data), f = JSON.parse(readFileSync(data, 'utf8')), R = await loadReader(data), {same, listed, cat} = R;
const {test, results} = suite(), hex = x => x.toString('hex'), vault = un(f.vault), K = f.keys, minute = 29800100n;
const kd = k => b64(R.keyDigest(un(k.signingKey))), key = ({signingSeed, signingKey}) => ({signingSeed, signingKey}), extra = {[f.lockers.sensitive]: f.extraSecret};
const all = {owner: key(K.owner), handoff: key(K.operator), recovery: key(K.recovery),
  ...Object.fromEntries(['membership', 'relocation', 'fewer-copies', 'loss', 'independent', 'resolution', 'fence'].map(n => [n, key(K.second)]))};
const pick = (...names) => Object.fromEntries(names.map(n => [n, all[n]]));
const joiner = {...K.joiner, name: 'New tablet'}, laptop = f.writers.laptop, phone = f.writers.phone;

// One state of the vault. Every accepted change gives the next one.
class State {
  constructor(o, recovery = false) {
    Object.assign(this, o);
    this.v = R.readVault({root: this.root, vault, store: this.store, at: this.at, recovery, extra: id => this.extra[b64(id)] && un(this.extra[b64(id)])});
    this.parts = contentsOf(R, this.v, this.root, this.store, this.extra);
  }
  request(change, keys = {}, more = {}) {
    return {op: 'change', vault: f.vault, root: b64(this.root), extraSecrets: this.extra, tip: b64(this.tip), ...b64(this.root) === f.root && change.do !== 'recover' ? {accepted: {tip: f.accepted, record: f.acceptedRecord}} : {}, boxes: this.store,
      device: laptop, now: String(minute), change, keys, ...more};
  }
}
const base0 = {root: un(f.root), vault, store: f.store, accepted: {tip: un(f.accepted), record: un(f.acceptedRecord)}, tip: un(f.register).subarray(8)};
const base = new State({root: un(f.root), store: f.store, tip: base0.tip, at: R.follow(base0), extra});
const secrets = [f.root, f.extraSecret, f.expected.password, ...Object.values(all).map(k => k.signingSeed), laptop.signingSeed, laptop.kemSeed,
  ...f.business.people.flatMap(p => [p.signingSeed, p.kemSeed])];
const missing = new Set(), send = async (q, name) => {
  const a = await ask(command, q, {timeout: 240000, secrets});
  if (a.unsupported === true) { missing.add(name); throw new NotBuilt(name); }
  return a;
};
const text = v => JSON.stringify([...v.items].map(([n, i]) => [n, b64(i.get(1)), Number(i.get(2)), i.get(4), i.get(5)?.map(x => [Number(x[0]), x[2], b64(x[3])]), i.get(9)?.map(x => [x[1], Number(x[2])]).sort()]).sort());

// Makes one change and checks everything that must hold for all of them.
async function make(from, name, q, {head = true, newRoot = false, shut = [], own = laptop} = {}) {
  const a = await send(q, name);
  need(!a.refused, 'refused: ' + String(a.why ?? 'no reason given').slice(0, 160));
  need(a.boxes && typeof a.boxes === 'object', 'no boxes in the answer');
  for (const [k, x] of Object.entries(a.boxes)) need(hex(sha384(un(x))) === k, 'a box is not named by its digest');
  const store = {...from.store, ...a.boxes}, tip = un(a.tip), root = newRoot ? un(a.root ?? '') : from.root;
  const step = {root: from.root, vault, store, tip, accepted: {tip: from.tip, record: from.at.raw}};
  need(tip.length === 56 && tip.readBigUInt64BE(0) === from.tip.readBigUInt64BE(0) + 1n, 'the tip does not name the next entry');
  if (newRoot) need(root.length === 32 && !same(root, from.root), 'the answer needs the new root');
  const at = R.follow({...step, newRoot: newRoot ? root : undefined}), to = new State({root, store, tip, at: {...at, head: at.head ?? from.at.head}, extra: a.extraSecret ? {...from.extra, [q.change.locker]: a.extraSecret} : from.extra});
  const fresh = Object.keys(a.boxes).filter(k => !from.store[k]), old = new Set(Object.values(from.store).map(x => saltOf(un(x))));
  const salts = fresh.map(k => saltOf(un(a.boxes[k])));
  need(new Set(salts).size === salts.length && !salts.some(s => old.has(s)), 'a salt was used twice');
  if (!head) need(fresh.length === 1, 'this change adds one entry and nothing else');
  need(text(to.v) === text(from.v), 'an item was lost or changed');
  R.checkLocks(from.v.cover.get(3), to.v.cover.get(3), shut.length > 0);
  for (const id of shut) need(!listed(to.v.record.get(12), un(id)) && listed(to.v.record.get(13), un(id)), 'the device can still save');
  if (head) {
    const mine = v => v.cover.get(6).find(x => same(x[0], un(own.id)))?.[1] ?? 0n;
    need(mine(to.v) === mine(from.v) + 1n, 'the change needs one new page in the log of the device that made it');
    need(from.v.cover.get(6).every(([id, n]) => to.v.cover.get(6).some(x => same(x[0], id) && x[1] >= n)), "another device's log is gone");
  }
  for (const n of [7, 8, 9]) if (!same(R.encode(to.v.control.get(n)), R.encode(from.v.control.get(n))) && !newRoot && q.change.do !== 'renew') throw new Error('the trash, retired IDs or approval number changed');
  return Object.assign(to, {answer: a});
}
const refuse = async (q, name) => {
  const a = await send(q, name);
  need(a.refused === true, 'accepted. It must be refused');
  need(!a.boxes && !a.tip && !a.root, 'refused, but returned a change');
};
// The refusals only count once the program can make the change.
const built = new Set();
const good = (part, name, f) => test(name, async () => { const r = await f(); built.add(part); return r; });
const bad = (part, name, q, state) => test('refuse: ' + name, async () => {
  if (missing.has(part)) throw new NotBuilt(part);
  need(built.has(part), 'the correct change must work first');
  await refuse(typeof q === 'function' ? q() : q, part);
});
const devices = v => v.control.get(1).map(d => d.get(2));

// Adding and removing a device.
const enroll = {do: 'enroll', device: joiner}, enrollKeys = pick('owner', 'membership');
let three;
await good('adding a device', 'add a device', async () => {
  three = await make(base, 'adding a device', base.request(enroll, enrollKeys));
  need(listed(three.v.record.get(12), un(joiner.id)) && devices(three.v).includes('New tablet'), 'the device is not in both lists');
});
for (const [name, change, keys, more] of [
  ['add a device without the membership key', enroll, pick('owner')],
  ['add a device without the owner', enroll, pick('membership')],
  ['add a device with the owner key in both places', enroll, {owner: all.owner, membership: all.owner}],
  ['add a device that was removed before', {do: 'enroll', device: {...f.writers.removed, name: 'Old phone'}}, enrollKeys],
  ['add a device that is already there', {do: 'enroll', device: {...phone, name: 'Phone again'}}, enrollKeys],
  ['add a device whose ID does not match its keys', {do: 'enroll', device: {...joiner, kemKey: phone.kemKey}}, enrollKeys],
  ['add a device from a removed device', enroll, enrollKeys, {device: f.writers.removed}],
]) await bad('adding a device', name, base.request(change, keys, more));
await good('removing a device', 'remove a device, and mark lockers it may still open', async () => {
  const to = await make(base, 'removing a device', base.request({do: 'remove', device: phone.id}, enrollKeys), {shut: [phone.id]});
  need(devices(to.v).includes('Phone'), 'keep a removed device in the list while its log is linked');
});
await bad('removing a device', 'remove a device from one whose keys do not match its ID', base.request({do: 'remove', device: phone.id}, enrollKeys, {device: {...laptop, kemKey: joiner.kemKey}}));
await bad('removing a device', 'a device removes itself', base.request({do: 'remove', device: laptop.id}, enrollKeys));
await bad('removing a device', 'remove a device without the membership key', base.request({do: 'remove', device: phone.id}, pick('owner')));

// A new root.
const cred = () => b64(R.keyDigest(un(K.newRecovery.signingKey))), rotate = (...ds) => ({do: 'rotate', keep: ds.map(d => d.id), credential: cred()});
const byRecovery = pick('owner', 'recovery');
let turned, dropped;
const reads = (from, to, d) => R.follow({root: from.root, vault, store: to.store, tip: to.tip, accepted: {tip: from.tip, record: from.at.raw}, device: {id: un(d.id), seed: un(d.kemSeed)}});
// Nothing that the old root opened may stay in use.
function sealedAgain(from, to) {
  for (const [id, p] of to.parts) {
    const was = from.parts.get(id);
    if (p.extra) { need(same(p.link[0], was.link[0]), 'a locker with an extra lock stays as it is'); continue; }
    need(!same(p.link[0], was.link[0]) && p.dataKey !== was.dataKey, 'an item kept its old box or data key');
    const old = was.files.flatMap(x => [hex(x[0]), hex(x[3])]);
    for (const x of p.files) {
      need(!old.includes(hex(x[0])) && !old.includes(hex(x[3])), 'a file kept its old ID or key');
      const before = was.files.find(y => y[1] === x[1]);
      need(before && R.readFile(x, vault, to.store).equals(R.readFile(before, vault, from.store)), 'a file changed');
    }
  }
  const pages = s => s.v.cover.get(6).flatMap(([id, n, d]) => R.readLog(R.kdf(s.root, 'activity', vault, 32), vault, id, s.v.control.get(1).find(x => same(x.get(1), id)).get(3), n, d, x => { need(s.store[hex(x)], 'missing log page'); return un(s.store[hex(x)]); }).map(p => hex(R.encode(p))));
  const now = pages(to);
  need(pages(from).every(p => now.includes(p)), 'a page of an activity log was lost or changed');
}
await good('changing the root', 'change the root and keep the other device', async () => {
  const to = await make(base, 'changing the root', base.request(rotate(laptop, phone), byRecovery), {newRoot: true});
  sealedAgain(base, to);
  need(same(reads(base, to, phone).root, to.root), 'the kept device does not get the new root');
  need(to.v.cover.get(3).every(l => !l.has(5)), 'no device was shut out, so no locker is exposed');
  turned = to;
});
await good('changing the root', 'change the root and shut a device out', async () => {
  const to = await make(base, 'changing the root', base.request(rotate(laptop), byRecovery), {newRoot: true, shut: [phone.id]});
  sealedAgain(base, to);
  let got; try { got = reads(base, to, phone); } catch { /* as it should */ }
  need(!got, 'the device that was shut out still gets the new root');
  need(to.v.cover.get(3).every(l => !l.has(4) || l.get(5) === true), 'the locker with an extra lock must be marked as exposed');
  dropped = to;
});
await good('changing the root', 'change the root with a second device instead of the recovery key', () =>
  make(base, 'changing the root', base.request(rotate(laptop, phone), {owner: all.owner, cosigner: phone}), {newRoot: true}));
await test('two changes of root never give the same root', async () => {
  if (missing.has('changing the root')) throw new NotBuilt('changing the root');
  need(turned && dropped && !same(turned.root, dropped.root), 'the new root is not random');
});
for (const [name, change, keys] of [
  ['change the root without the owner', rotate(laptop, phone), pick('recovery')],
  ['change the root with only the owner', rotate(laptop, phone), pick('owner')],
  ['change the root with this same device as the second one', rotate(laptop, phone), {owner: all.owner, cosigner: laptop}],
  ['keep a device that was removed', rotate(laptop, f.writers.removed), byRecovery],
  ['leave out the device that makes the change', rotate(phone), byRecovery],
  ['change the root without a new recovery credential', {do: 'rotate', keep: [laptop.id, phone.id]}, byRecovery],
  ['use the old recovery credential again', {...rotate(laptop, phone), credential: b64(R.keyDigest(un(K.recovery.signingKey)))}, byRecovery],
]) await bad('changing the root', name, base.request(change, keys));
// Read-only members. A reader has the root and can't save.
const RO = 'read-only members', viewer = {...joiner, name: 'Screen in the hall'}, asReader = {do: 'add-reader', device: viewer}; let watched;
await good(RO, 'add a reader', async () => {
  watched = await make(base, RO, base.request(asReader, enrollKeys)); need(!listed(watched.v.record.get(12), un(viewer.id)) && listed(watched.v.record.get(18) ?? [], un(viewer.id)) && devices(watched.v).includes(viewer.name), 'it must be a reader in the owner record, with its keys in the control box');
});
const seen = () => { if (missing.has(RO)) throw new NotBuilt(RO); need(watched, 'adding a reader must work first'); return watched; };
const writing = (s, d) => ({...s.request({}), op: 'save', change: undefined, keys: undefined, device: d, changes: [{do: 'add', locker: f.lockers.personal, name: 'By a reader', kind: 1, destinations: ['new.example'], values: [{type: 1, label: 'Password', value: b64('Made-up-32')}]}]});
await test('refuse: a reader saves', async () => { const s = seen(); const a = await send(writing(s, laptop), 'saving'); need(!a.refused, 'the others must still be able to save: ' + a.why); await refuse(writing(s, viewer), 'saving'); });
await good(RO, 'make a reader a writer', async () => { const s = seen(), to = await make(s, RO, s.request({do: 'enroll', device: viewer}, enrollKeys)); need(listed(to.v.record.get(12), un(viewer.id)) && !to.v.record.has(18), 'it must move from one list to the other'); });
await good(RO, 'make a writer a reader', async () => { const to = await make(base, RO, base.request({do: 'add-reader', device: {...phone, name: 'Phone'}}, enrollKeys)); need(!listed(to.v.record.get(12), un(phone.id)) && listed(to.v.record.get(18), un(phone.id)), 'it must move from one list to the other'); await refuse(writing(to, phone), 'saving'); });
await good(RO, 'remove a reader', async () => { const s = seen(), to = await make(s, RO, s.request({do: 'remove', device: viewer.id}, enrollKeys), {shut: [viewer.id]}); need(!to.v.record.has(18), 'it is still a reader'); });
await good(RO, 'change the root and keep a reader', async () => { const s = seen(), to = await make(s, RO, s.request({...rotate(laptop, phone), keepReaders: [viewer.id]}, byRecovery), {newRoot: true}); need(same(reads(s, to, viewer).root, to.root), 'the reader does not get the new root'); });
await good(RO, 'change the root and leave a reader out', async () => { const s = seen(), to = await make(s, RO, s.request(rotate(laptop, phone), byRecovery), {newRoot: true, shut: [viewer.id]}); let got; try { got = reads(s, to, viewer); } catch { /* as it should */ } need(!got, 'the reader still gets the new root'); });
for (const [name, change, keys, more] of [['add a reader without the membership key', asReader, pick('owner')], ['add a removed device as a reader', {do: 'add-reader', device: {...f.writers.removed, name: 'Old phone'}}, enrollKeys], ['keep a stranger as a reader', {...rotate(laptop, phone), keepReaders: [viewer.id]}, byRecovery]]) await bad(RO, name, base.request(change, keys, more));
await bad(RO, 'a reader adds a device', () => { const s = seen(); return s.request({do: 'enroll', device: {...f.sharing.stranger, name: 'Friend'}}, enrollKeys, {device: viewer}); });
await bad(RO, 'change the root with a reader as the second device', () => { const s = seen(); return s.request(rotate(laptop, phone), {owner: all.owner, cosigner: viewer}); });
// Saving into a locker that a removed device may still open.
const saveIn = (s, more) => ({...s.request(null), op: 'save', change: undefined, keys: undefined, changes: [{do: 'add', locker: f.lockers.sensitive, name: 'New here', kind: 1, destinations: ['new.example'], values: [{type: 1, label: 'Password', value: b64('Made-up-31')}], ...more}]});
await test('refuse: save in an exposed locker', async () => {
  if (!dropped) throw new NotBuilt('changing the root');
  for (const q of [saveIn(dropped), {...saveIn(dropped), changes: [{do: 'rename', item: b64(dropped.v.items.get('Release signing').get(1)), name: 'Other name'}]}]) await refuse(q, 'saving');
  const a = await send({...saveIn(dropped), changes: [{...saveIn(dropped).changes[0], locker: f.lockers.personal}]}, 'saving'); need(!a.refused, 'the other lockers must still take changes: ' + a.why);
});
await good('renewing an extra lock', 'renew an exposed locker', async () => {
  need(dropped || !missing.has('changing the root'), 'changing the root must work first');
  if (!dropped) throw new NotBuilt('renewing an extra lock');
  const id = f.lockers.sensitive, was = dropped.v.cover.get(3).find(l => b64(l.get(1)) === id);
  const to = await make(dropped, 'renewing an extra lock', dropped.request({do: 'renew', locker: id})), l = to.v.cover.get(3).find(l => b64(l.get(1)) === id), a = to.answer;
  need(!l.has(5) && !same(l.get(4), was.get(4)), 'the locker needs a new key slot and no mark');
  need(a.extraSecret !== f.extraSecret && Array.isArray(a.halves) && same(R.joinKit(2, ...a.halves), un(a.extraSecret)), 'the answer needs the new extra secret and a lock kit for it');
  for (const [item, p] of to.parts) if (p.extra) { const o = dropped.parts.get(item); need(p.key !== o.key, 'the locker kept its old key'); need(p.dataKey !== o.dataKey && !same(p.link[0], o.link[0]), 'an item kept its old data key'); }
});
await bad('renewing an extra lock', 'renew a locker without an extra lock', () => dropped.request({do: 'renew', locker: f.lockers.personal}));
await bad('renewing an extra lock', 'renew a locker that is closed', () => dropped.request({do: 'renew', locker: f.lockers.sensitive}, {}, {extraSecrets: {}}));

// Recovery.
const toKey = {do: 'recovery', profile: 1}, newRecovery = key(K.newRecovery), people = K.people, toPeople = {do: 'recovery', profile: 3, dealing: f.people.dealing};
let none, trusted;
await good('changing recovery', 'replace the recovery key', async () => {
  const to = await make(base, 'changing recovery', base.request(toKey, {...byRecovery, newRecovery}), {head: false});
  need(b64(to.v.record.get(10)) === kd(newRecovery), 'the new key is not in the record');
});
await good('changing recovery', 'turn recovery off, then add it with a separate key', async () => {
  none = await make(base, 'changing recovery', base.request({do: 'recovery', profile: 0}, byRecovery), {head: false});
  need(none.v.record.get(8)[0] === 0n, 'recovery is still on');
  await make(none, 'changing recovery', none.request(toKey, {...pick('owner', 'independent'), newRecovery}), {head: false});
});
await good('changing recovery', 'add recovery with a second device', () => make(none, 'changing recovery', none.request(toKey, {owner: all.owner, cosigner: phone, newRecovery}), {head: false}));
for (const [name, change, keys, off] of [
  ['replace the recovery key without the old one', toKey, {...pick('owner', 'independent'), newRecovery}],
  ['add recovery with only the owner key', toKey, {owner: all.owner, newRecovery}, true],
  ['add recovery with the owner key as the separate key', toKey, {owner: all.owner, independent: all.owner, newRecovery}, true],
  ['add recovery without proof of the new key', toKey, pick('owner', 'independent'), true],
  ['use a retired recovery key', toKey, {...pick('owner', 'independent'), newRecovery: all.recovery}, true],
  ['change nothing into nothing', {do: 'recovery', profile: 0}, pick('owner', 'independent'), true],
]) await bad('changing recovery', name, () => (off ? none : base).request(change, keys));
await good('trusted people', 'name three trusted people', async () => {
  trusted = await make(base, 'trusted people', base.request(toPeople, byRecovery, {newPeople: people}), {head: false});
  R.currentDealing(R.readDealing(un(f.people.dealing)), trusted.v.record);
});
const five = f.business.people, toFive = {...toPeople, dealing: f.business.dealing}, businessPart = 'business trustees';
let business;
await good(businessPart, 'name five trusted people', async () => {
  business = await make(base, businessPart, base.request(toFive, byRecovery, {newPeople: five}), {head: false});
  R.currentDealing(R.readDealing(un(f.business.dealing)), business.v.record);
});
await bad(businessPart, 'name five trustees with only four acceptances', base.request(toFive, byRecovery, {newPeople: five.slice(0, 4)}));
// A dealing that names exactly these people, so only the rule about them can refuse.
const naming = xs => { const d = new Map(parseDealing()); d.set(4, R.sortBytes(xs.map(x => un(x.id)))); return b64(R.encode(d)); }, parseDealing = () => R.parse(un(f.people.dealing));
for (const [name, more] of [['name two trusted people', people.slice(0, 2)], ['name the same person twice', [people[0], people[0], people[1]]], ['name a device as a trusted person', [people[0], people[1], phone]],
  ['name an approval key as a trusted person', [people[0], people[1], K.second]]]) await bad('trusted people', name, base.request({...toPeople, dealing: naming(more)}, byRecovery, {newPeople: more}));

// Recovering on a new device.
const recover = {do: 'recover', credential: cred()}, on = d => ({device: d, extraSecrets: {}});
const recovers = (from, keys, more) => async () => {
  const start = new State({...from, extra: {}}, true);
  const {approvers, ...rest} = more ?? {}, to = await make(start, 'recovering', start.request({...recover, approvers}, keys, {...on(joiner), ...rest}), {newRoot: true, shut: [laptop.id, phone.id], own: joiner});
  sealedAgain(start, to);
  for (const l of start.v.cover.get(3).filter(l => l.has(4))) {
    const kept = to.v.cover.get(3).find(x => same(x.get(1), l.get(1)));
    need(kept && same(kept.get(4), l.get(4)) && same(R.encode(kept.get(3)), R.encode(l.get(3))),
      'recovery lost or changed a closed locker');
  }
  need(to.v.record.get(12).length === 1 && !to.v.record.get(15), 'the new device must be the only one that saves');
  return to;
};
await good('recovering', 'recover with the recovery key', recovers(base, pick('recovery')));
// The old tip and credentials are valid. Only the indicated source box fails.
function incomplete(from, digest, keys, more = {}, corrupt = false) {
  const boxes = {...from.store}, address = hex(digest);
  need(boxes[address], 'expected a source box in the fixture');
  if (corrupt) {
    const bytes = un(boxes[address]);
    bytes[bytes.length - 1] ^= 1;
    boxes[address] = b64(bytes);
  } else delete boxes[address];
  return from.request(recover, keys, {...on(joiner), ...more, boxes});
}
const piece = [...base.parts.values()].filter(p => !p.extra).flatMap(p => p.files).find(f => f[4].length > 1)[4][1];
await bad('recovering', 'recover without the second file piece', () => incomplete(base, piece, pick('recovery')));
await bad('recovering', 'recover with a damaged file piece', () => incomplete(base, piece, pick('recovery'), {}, true));
await bad('recovering', 'waive a missing piece with the owner and loss keys', () => incomplete(base, piece, pick('recovery', 'owner', 'loss')));
await bad('recovering', 'recover without an activity page', () => incomplete(base, base.v.cover.get(6)[0][2], pick('recovery')));
await bad('recovering', 'drop a closed locker with a missing book', () => incomplete(base, base.v.cover.get(3).find(l => l.has(4)).get(3)[0], pick('recovery')));
await good('recovering', 'recover with two trusted people', async () => { if (!trusted) throw new NotBuilt('trusted people'); await recovers(trusted, {}, {people: people.slice(1)})(); });
if (trusted) await bad('recovering', 'recover with two trustees but a missing file piece', () =>
  incomplete(trusted, piece, {}, {people: people.slice(1)}));
await good('business recovery', 'recover with three of five', async () => {
  if (!business) throw new NotBuilt(businessPart);
  await recovers(business, {}, {people: [five[4], five[0], five[2]]})();
});
if (business) {
  await bad('business recovery', 'recover with three trustees but a missing file piece', () =>
    incomplete(business, piece, {}, {people: [five[4], five[0], five[2]]}));
  await bad('business recovery', 'recover with only two of five', business.request(recover, {}, {...on(joiner), people: five.slice(0, 2)}));
  await bad('business recovery', 'count a business trustee twice', business.request(recover, {}, {...on(joiner), people: [five[1], five[3], five[1]]}));
}
const roles = (...xs) => xs.map(([n, k]) => [n, kd(k)]);
let single;
await good('recovering', 'recover with another set of approval keys', async () => {
  single = await recovers(base, pick('recovery'), {approvers: roles([1, K.owner], [6, K.owner])})(); need(single.v.record.get(17).length === 2, 'the new approvers are not in the record');
});
await test('refuse: freeze a vault that nobody could unfreeze', async () => { if (!single || missing.has('freezing')) throw new NotBuilt('freezing'); await refuse(single.request({do: 'freeze'}, {}, {device: joiner}), 'freezing'); });
await test('refuse: add recovery when the owner holds the separate key too', async () => {
  if (!single || missing.has('changing recovery')) throw new NotBuilt('changing recovery');
  const off = await make(single, 'changing recovery', single.request({do: 'recovery', profile: 0}, {owner: all.owner, recovery: newRecovery}, {device: joiner}), {head: false});
  await refuse(off.request({...toKey}, {owner: all.owner, independent: all.owner, newRecovery: key(K.spare)}, {device: joiner}), 'changing recovery');
});
for (const [name, q] of [
  ['recover without an owner among the approvers', () => base.request({...recover, approvers: roles([2, K.second])}, pick('recovery'), on(joiner))],
  ['recover with a trusted person as an approver', () => trusted.request({...recover, approvers: roles([1, people[0]])}, {}, {...on(joiner), people: people.slice(1)})],
  ['recover with a credential that was used before', () => base.request({...recover, credential: b64(base.v.record.get(10))}, pick('recovery'), on(joiner))],
  ['recover without the recovery key', () => base.request(recover, pick('owner', 'independent'), on(joiner))],
  ['recover with another recovery key', () => base.request(recover, {recovery: newRecovery}, on(joiner))],
  ['recover on a device that was removed', () => base.request(recover, pick('recovery'), on({...f.writers.removed, name: 'Old phone'}))],
  ['recover on a device that still saves', () => base.request(recover, pick('recovery'), on({...laptop, name: 'Laptop'}))],
  ['recover with one trusted person', () => (trusted ?? base).request(recover, {}, {...on(joiner), people: people.slice(0, 1)})],
  ['recover with one trusted person twice', () => (trusted ?? base).request(recover, {}, {...on(joiner), people: [people[0], people[0]]})],
]) await bad('recovering', name, q);

// Approval keys.
const replace = (lost, keys) => base.request({do: 'replace-key', lost: kd(lost)}, {newApprover: key(K.spare), ...keys});
await good('replacing an approval key', 'replace the membership key', async () => {
  const to = await make(base, 'replacing an approval key', replace(K.second, byRecovery), {head: false}), now = to.v.record.get(17), was = base.v.record.get(17);
  need(now.length === was.length && now.every(([r, d], i) => r === was[i][0] && b64(d) === (b64(was[i][1]) === kd(K.second) ? kd(K.spare) : b64(was[i][1]))), 'the new key must take exactly the roles of the old one');
});
await good('replacing an approval key', "replace the owner's key", () => make(base, 'replacing an approval key', replace(K.owner, {recovery: all.recovery, otherApprover: all.membership}), {head: false}));
for (const [name, q] of [
  ["replace the owner's key with only the recovery key", replace(K.owner, pick('recovery'))],
  ["replace the owner's key with the owner's key", replace(K.owner, {...byRecovery, otherApprover: all.owner})],
  ['replace a key with only the owner', replace(K.second, pick('owner'))],
  ['let the lost key help', replace(K.second, {owner: all.owner, otherApprover: all.membership})],
  ['let the old operator help', replace(K.second, {owner: all.owner, otherApprover: all.handoff})],
  ['take a key that already has a role', base.request({do: 'replace-key', lost: kd(K.second)}, {...byRecovery, newApprover: all.handoff})],
  ['replace a key that has no role', replace(K.friend, byRecovery)],
]) await bad('replacing an approval key', name, q);

// ChangeRoles. Only the coordinating writer receives the vault state.
// newApprovers stands in for detached signatures from the recipients.
const rolePart = 'changing roles', current = base.v.record.get(17).map(([r, d]) => [Number(r), b64(d)]);
const assign = changes => current.flatMap(([r, d]) => changes[r] === null ? [] : [[r, changes[r] ? kd(changes[r]) : d]]);
const vouch = {owner: all.owner, otherApprover: all.membership};
const changeRoles = (from, approvers, recipients = [], keys = vouch) =>
  from.request({do: 'change-roles', approvers}, keys, {newApprovers: recipients.map(key)});
const applyRoles = async (from, ...args) => {
  const q = changeRoles(from, ...args), to = await make(from, rolePart, q, {head: false});
  const raw = un(to.store[hex(to.tip.subarray(8))]), {entry} = R.openSlotOf(0, from.root, vault, to.tip.readBigUInt64BE(0), raw);
  need(R.parse(entry.get(7)).get(2) === 14n, 'expected a ChangeRoles plan');
  const actual = to.v.record.get(17).map(([r, d]) => [Number(r), b64(d)]);
  need(JSON.stringify(actual) === JSON.stringify(q.change.approvers), 'the resulting roles differ from the proposal');
  need(!to.answer.root, 'a role change must not return a root');
  return to;
};
const splitMembership = assign({2: K.spare});
await good(rolePart, 'split membership from the other approval roles', async () => {
  const to = await applyRoles(base, splitMembership, [K.spare]);
  need(!listed(to.v.record.get(11), un(kd(K.second))), 'a key that kept other roles was retired');
  await refuse(to.request(enroll, enrollKeys), rolePart);
  await make(to, rolePart, to.request(enroll, {owner: all.owner, membership: key(K.spare)}));
});
await good(rolePart, 'remove a role and add it back with a different key', async () => {
  const to = await applyRoles(base, assign({8: null}));
  need(listed(to.v.record.get(11), un(kd(K.operator))), 'a key losing its final role was not retired');
  await refuse(changeRoles(to, current, [K.operator]), rolePart);
  await applyRoles(to, assign({8: K.spare}), [K.spare]);
});
await good(rolePart, 'two recipients independently accept the same plan', () => applyRoles(base, assign({3: K.spare, 4: K.friend}), [K.friend, K.spare]));
await good(rolePart, 'use recovery authority and one acceptance for two roles', () => applyRoles(base, assign({2: K.spare, 3: K.spare}), [K.spare], byRecovery));
for (const [name, list, recipients, keys] of [
  ['drop the owner', current.slice(1), []],
  ['transfer ownership by editing roles', assign({1: K.spare}), [K.spare]],
  ['assign a role twice', [...current, current.at(-1)], []],
  ['repeat the same role list', current, []],
  ['skip one recipient', assign({3: K.spare, 4: K.friend}), [K.spare]],
  ['the owner acting alone', splitMembership, [K.spare], pick('owner')],
  ['the incoming key approves its own appointment', splitMembership, [K.spare], {owner: all.owner, otherApprover: key(K.spare)}],
  ['an existing approver authorizes its own gain', assign({8: K.second}), [K.second]],
  ['give membership to the recovery key', assign({2: K.recovery}), [K.recovery]],
]) await bad(rolePart, name, changeRoles(base, list, recipients, keys));

// Freezing.
let frozen;
await good('freezing', 'freeze the vault, then open it again', async () => {
  frozen = await make(base, 'freezing', base.request({do: 'freeze'}), {head: false});
  need(frozen.v.record.get(15) === true, 'the vault is not frozen');
  const to = await make(frozen, 'freezing', frozen.request({do: 'reconcile'}, pick('owner', 'resolution', 'fence')), {head: false});
  need(to.v.record.get(15) === false, 'the vault is still frozen');
});
await good('recovering', 'recover a frozen vault', async () => { if (!frozen) throw new NotBuilt('freezing'); await recovers(frozen, pick('recovery', 'resolution', 'fence'))(); });
if (frozen) await bad(rolePart, 'delegate while frozen', changeRoles(frozen, splitMembership, [K.spare]));
for (const [name, q] of [
  ['open a frozen vault without the fence key', () => frozen.request({do: 'reconcile'}, pick('owner', 'resolution'))],
  ['open a vault that is not frozen', () => base.request({do: 'reconcile'}, pick('owner', 'resolution', 'fence'))],
  ['add a device while frozen', () => frozen.request(enroll, enrollKeys)],
  ['change recovery while frozen', () => frozen.request(toKey, {...byRecovery, newRecovery})],
  ['clean up while frozen', () => frozen.request({do: 'clean-up'})],
]) await bad('freezing', name, q);

// Storage, the register, losses and clean-up.
const register = b64(randomBytes(32)), stores = base.v.record.get(14)[1].map(b64), storage = (copies, providers) => ({do: 'storage', copies, providers});
for (const by of ['handoff', 'fence']) await good('moving the register', 'move the register with a ' + by, async () => {
  const to = await make(base, 'moving the register', base.request({do: 'move', register, with: by}, pick('owner', by)), {head: false});
  need(b64(to.v.record.get(5)) === register, 'the record names another register');
});
await bad('moving the register', 'move to the same register', base.request({do: 'move', register: b64(base.v.record.get(5)), with: 'fence'}, pick('owner', 'fence')));
await bad('moving the register', 'move without the old register', base.request({do: 'move', register, with: 'fence'}, pick('owner')));
await good('changing storage', 'add a store', async () => {
  const want = [...stores, b64(randomBytes(32))], to = await make(base, 'changing storage', base.request(storage(2, want), pick('owner', 'relocation')), {head: false});
  need(to.v.record.get(14)[1].map(b64).join() === want.join(), 'the stores are wrong');
});
await good('changing storage', 'keep fewer copies', () => make(base, 'changing storage', base.request(storage(1, stores), pick('owner', 'relocation', 'fewer-copies')), {head: false}));
await bad('changing storage', 'keep fewer copies without that approval', base.request(storage(1, stores), pick('owner', 'relocation')));
await bad('changing storage', 'need more copies than there are stores', base.request(storage(3, stores), pick('owner', 'relocation')));
const gone = b64(randomBytes(48));
await good('accepting a loss', 'accept a loss', () => make(base, 'accepting a loss', base.request({do: 'accept-loss', lost: [gone], replaced: []}, pick('owner', 'loss'))));
await bad('accepting a loss', 'accept a loss that names nothing', base.request({do: 'accept-loss', lost: [], replaced: []}, pick('owner', 'loss')));
await bad('accepting a loss', 'accept a loss without that approval', base.request({do: 'accept-loss', lost: [gone], replaced: []}, pick('owner')));
await good('cleaning up', 'record a clean-up', () => make(base, 'cleaning up', base.request({do: 'clean-up'}), {head: false}));

finish('Changes with approvals', results, [
  'The tester held every made-up approval key at once. In the real product each approver signs on their own device, after seeing the change in plain words. Check that by hand.',
  'Not tested: what the screens say, who holds which key, and whether a named loss really had no copy.',
  'Passing does NOT mean that the client is secure. Use made-up data only until a person who knows security has reviewed it.'], data);
