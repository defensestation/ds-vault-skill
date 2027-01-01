// Tests saving. The program makes a save, and the project's own reader checks it.
//   node test-save.mjs [--group secrets|all] [--data format.json] -- <program> [arguments]
// Needs OpenSSL 3.5 or newer. Set OPENSSL to choose the binary.
import {readFileSync} from 'node:fs';
import {NotBuilt, ask, b64, findData, finish, loadReader, need, options, sha384, suite, un} from './common.mjs';

const {flags, command} = options(process.argv.slice(2));
if (!command.length || !['secrets', 'all'].includes(flags.group ?? 'all')) { console.error('usage: node test-save.mjs [--group secrets|all] [--data format.json] -- <program> [arguments]'); process.exit(2); }
const data = findData(flags.data), f = JSON.parse(readFileSync(data, 'utf8')), R = await loadReader(data);
const {test, results} = suite(), hex = x => x.toString('hex'), minute = 29800100n;
const base = {root: un(f.root), vault: un(f.vault), store: f.store, extra: un(f.extraSecret), accepted: {tip: un(f.accepted), record: un(f.acceptedRecord)}, tip: un(f.register).subarray(8)};
const before = {...R.readVault(base), at: R.follow(base)}, ID = name => b64(before.items.get(name).get(1));
const request = (changes, more = {}) => ({op: 'save', vault: f.vault, root: f.root, extraSecrets: {[f.lockers.sensitive]: f.extraSecret}, accepted: {tip: f.accepted, record: f.acceptedRecord},
  tip: b64(base.tip), boxes: f.store, device: f.writers.laptop, now: String(minute), changes, ...more});
const secretWords = ['synthetic-db-3', 'Correct-made-up-9', 'Second-made-up-10', f.root, f.extraSecret, f.expected.password, f.writers.laptop.signingSeed];
const send = q => ask(command, q, {timeout: 120000, secrets: secretWords});
const refused = async q => { const a = await send(q); need(a.refused === true, 'saved. It must be refused'); need(!a.boxes && !a.tip, 'refused, but boxes were returned'); };

// Finds one item's place: its locker, book entry and links.
function place(v, store, extra, id) {
  for (const l of v.cover.get(3)) {
    const lid = l.get(1), slot = l.get(4);
    const key = slot ? R.unseal(extra, 'slot', slot.subarray(0, 32), R.cat(base.vault, lid), slot.subarray(32)) : R.kdf(base.root, 'locker', R.cat(base.vault, lid), 32);
    const book = R.openBox(R.KIND.book, R.kdf(key, 'book', R.cat(base.vault, lid), 32), base.vault, lid, l.get(3)[1], un(store[hex(l.get(3)[0])]));
    const entry = book.get(2).find(e => b64(e.get(1)) === id);
    if (entry) return {locker: b64(lid), entry, link: entry.get(5), bookVersion: l.get(3)[1], book, key};
  }
}
const dataKey = (p, id, store) => {
  const x = un(store[hex(p.link[0])]), context = R.cat(x.subarray(0, 8), base.vault, un(id), R.u64(p.link[1]));
  return hex(R.unseal(R.kdf(p.key, 'wrap', R.cat(base.vault, un(p.locker), un(id), R.u64(p.link[1])), 32), 'data', x.subarray(8, 40), context, x.subarray(40, 88)));
};
// Checks one answer completely and returns the vault after it.
function check(q, a, from, {boxes, items, changed = [], device = 'laptop', control = false, folders = false}) {
  need(!a.refused, 'refused: ' + String(a.why ?? 'no reason given').slice(0, 160));
  need(a.boxes && typeof a.boxes === 'object', 'no boxes in the answer');
  const made = Object.entries(a.boxes).filter(([k]) => !q.boxes[k]), store = {...q.boxes, ...a.boxes}, tip = un(a.tip);
  for (const [k, x] of Object.entries(a.boxes)) need(hex(sha384(un(x))) === k, 'a box is not named by its digest');
  need(tip.length === 56 && tip.readBigUInt64BE(0) === from.at.number + 1n, 'the tip does not name the next entry');
  const now = {...base, store, tip, accepted: {tip: un(q.tip), record: from.at.raw}}, v = {...R.readVault(now), at: R.follow(now), store};
  need(v.record.get(3) === from.record.get(3) + 1n, 'sequence');
  need(made.length === boxes, `${made.length} new boxes, not ${boxes}`);
  need(v.items.size === items, `${v.items.size} items, not ${items}`);
  const count = made.reduce((n, [, x]) => (n[un(x)[5]] = (n[un(x)[5]] ?? 0) + 1, n), {});
  need(count[1] === 1 && count[6] === 1 && count[7] === 1, 'a save has one new cover sheet, one activity box and one entry');
  need(v.cover.get(7) === BigInt(q.now), 'the saving time is wrong');
  for (const [k, moves] of [[4, control], [5, folders]]) {
    const [was, is] = [from.cover.get(k), v.cover.get(k)], what = k === 4 ? 'the control box' : 'the folder box';
    need(R.same(was[0], is[0]) !== moves, moves ? what + ' must change' : what + ' changed for no reason');
    need(is[1] === was[1] + (moves ? 1n : 0n), what + ' has the wrong version');
  }
  // Nothing else may move.
  const where = v.cover.get(3), old = from.cover.get(3);
  need(where.length === old.length, 'number of lockers');
  for (const [name, item] of from.items) {
    const id = b64(item.get(1));
    if (changed.includes(id)) continue;
    need(R.same(place(v, store, base.extra, id).link[0], place(from, q.boxes, base.extra, id).link[0]), 'an item that did not change was written again: ' + name);
  }
  old.forEach((l, i) => {
    const moved = !R.same(l.get(3)[0], where[i].get(3)[0]);
    need(where[i].get(3)[1] === l.get(3)[1] + (moved ? 1n : 0n), 'a book version did not rise by one');
    need(!moved || un(store[hex(where[i].get(3)[0])]).length >= un(q.boxes[hex(l.get(3)[0])]).length, 'a book got smaller');
  });
  // The activity log.
  const id = un(f.writers[device].id), head = v.cover.get(6).find(x => R.same(x[0], id)), last = from.cover.get(6).find(x => R.same(x[0], id));
  need(head && head[1] === (last?.[1] ?? 0n) + 1n, 'the saving device needs one new log page');
  for (const x of from.cover.get(6)) if (!R.same(x[0], id)) need(v.cover.get(6).some(y => R.same(x[2], y[2])), "another device's log changed");
  const pages = R.readLog(R.kdf(base.root, 'activity', base.vault, 32), base.vault, id, un(f.writers[device].signingKey), head[1], head[2], d => { need(store[hex(d)], 'missing log page'); return un(store[hex(d)]); });
  const written = pages.at(-1).get(5), names = (action, item) => written.some(e => e[1] === action && (!item || b64(e[2]) === item));
  for (const c of q.changes) if (!c.quiet) need(names(c.do === 'delete' ? 11n : 10n, c.item), 'the log does not name the change');
  return v;
}
const add = {do: 'add', locker: f.lockers.personal, name: 'New site', kind: 1, destinations: ['new.example'], values: [{type: 2, label: 'User name', value: b64('sam')}, {type: 1, label: 'Password', value: b64('Correct-made-up-9')}]};
const edit = {do: 'edit', item: ID('Example bank'), label: 'Password', value: b64('Correct-made-up-9')}, rename = {do: 'rename', item: ID('Example bank'), name: 'My bank'};
const current = (item, label) => { const xs = item.get(5).filter(v => v[2] === label && v[0] === 2n); need(xs.length === 1, 'exactly one value must be current'); return xs[0][3].toString(); };
if (flags.group === 'secrets') {
  await test('edit one application secret and preserve every unrelated entry', async () => {
    const name = 'Orders database', id = ID(name), old = before.items.get(name);
    const q = request([{do: 'edit', item: id, label: 'Current', value: b64('synthetic-db-3')}]);
    const answer = await send(q);
    const v = check(q, answer, before, {boxes: 5, items: 7, changed: [id]});
    need(Object.keys(answer.boxes).length === 5, 'return only newly written boxes');
    const item = v.items.get(name), previous = place(before, f.store, base.extra, id), next = place(v, v.store, base.extra, id);
    need(b64(item.get(1)) === id && current(item, 'Current') === 'synthetic-db-3', 'wrong secret');
    need(item.get(3) === old.get(3) + 1n && item.get(7) === minute, 'revision or time');
    need(next.link[1] === previous.link[1] + 1n && next.locker === previous.locker, 'item version or locker');
    need(dataKey(next, id, v.store) !== dataKey(previous, id, f.store), 'data key reused');
    const changedEntry = new Map(previous.entry).set(5, next.link);
    need(R.same(R.encode(changedEntry), R.encode(next.entry)), 'secret metadata changed');
    const expected = new Map(old).set(3, old.get(3) + 1n).set(7, minute);
    expected.set(5, old.get(5).map(x => x[2] === 'Current' ? [...x.slice(0, 3), un(q.changes[0].value)] : x));
    need(R.same(R.encode(expected), R.encode(item)), 'unrequested change to the secret');
    for (const [key, entry] of before.entries) {
      if (b64(entry.get(1)) !== id) need(R.same(R.encode(entry), R.encode(v.entries.get(key))), 'unrelated book entry changed');
    }
  });
  finish('Secrets edit', results, ['Only a single edit in a mixed vault was tested. This does not qualify a full writer.'], data);
} else {
  const runs = [], salts = new Map(Object.values(f.store).map(x => un(x)).map(x => [hex(x.subarray(...(x[5] === 7 ? [56, 88] : [8, 40]))), 'the test data'])), keys = new Set();

  for (const n of [1, 2]) await test(`change a password, run ${n}`, async () => {
    const q = request([edit]), a = await send(q), v = check(q, a, before, {boxes: 5, items: 7, changed: [edit.item]}), item = v.items.get('Example bank'), old = before.items.get('Example bank');
    need(current(item, 'Password') === 'Correct-made-up-9', 'the new password was not saved');
    need(current(item, 'User name') === current(old, 'User name'), 'another value changed');
    const p = place(v, v.store, base.extra, edit.item);
    need(p.link[1] === place(before, f.store, base.extra, edit.item).link[1] + 1n, 'item version did not rise by one');
    need(item.get(3) === old.get(3) + 1n, 'security revision did not rise by one');
    need(item.get(7) === minute, 'the time of the change is wrong');
    const k = dataKey(p, edit.item, v.store);
    need(!keys.has(k) && k !== dataKey(place(before, f.store, base.extra, edit.item), edit.item, f.store), 'a data key was used twice');
    keys.add(k); runs.push([q, a, v]);
  });
  await test('every salt is new', () => {
    need(runs.length === 2, 'both runs must work first');
    for (const [, a] of runs) for (const x of Object.values(a.boxes).map(x => un(x))) {
      const s = hex(x.subarray(...(x[5] === 7 ? [56, 88] : [8, 40])));
      need(!salts.has(s), 'a salt was also used in ' + salts.get(s));
      need(new Set(un(b64(Buffer.from(s, 'hex')))).size > 8, 'a salt is not random');
      salts.set(s, 'another box');
    }
  });
  await test('add an item', async () => {
    const q = request([add]), v = check(q, await send(q), before, {boxes: 5, items: 8}), item = v.items.get('New site');
    need(item && current(item, 'Password') === 'Correct-made-up-9' && item.get(3) === 1n && item.get(4).join() === 'new.example', 'the new item is wrong');
    need(place(v, v.store, base.extra, b64(item.get(1))).link[1] === 1n, 'a new item starts at version 1');
  });
  await test('rename an item without writing it again', async () => {
    const q = request([rename]), v = check(q, await send(q), before, {boxes: 4, items: 7, changed: [rename.item]});
    need(v.items.has('My bank') && !v.items.has('Example bank'), 'the name was not changed');
    need(R.same(place(v, v.store, base.extra, rename.item).link[0], place(before, f.store, base.extra, rename.item).link[0]), 'a new name must not write the item again');
  });
  // Items that sit in a folder, have a permission, or live behind an extra lock.
  const folderOf = (v, store) => R.openBox(R.KIND.folders, R.kdf(base.root, 'folders', base.vault, 32), base.vault, R.zero(32), v.cover.get(5)[1], un(store[hex(v.cover.get(5)[0])]));
  const inFolder = id => folderOf(before, f.store).get(1).some(x => x.get(4).some(i => b64(i) === id));
  const usable = before.control.get(4).map(x => b64(x.get(3))).find(inFolder), pending = b64(before.control.get(5)[0].get(4));
  for (const [name, id, expect] of [['delete an item', edit.item, {boxes: 5}], ['delete an item that an application may use', usable, {boxes: 6, folders: true}],
    ['delete an item behind an extra lock', pending, {boxes: 5}]]) await test(name, async () => {
    const q = request([{do: 'delete', item: id}]), v = check(q, await send(q), before, {items: 6, changed: [id], control: true, ...expect}), c = v.control;
    need([...v.items.values()].every(i => b64(i.get(1)) !== id), 'the item is still there');
    const bin = c.get(8).filter(x => b64(x.get(1)) === id), old = place(before, f.store, base.extra, id);
    need(bin.length === 1 && b64(bin[0].get(2)) === old.locker, 'the trash entry is missing or wrong');
    need(bin[0].get(4) >= minute + 43200n, 'the trash must keep it for at least 30 days');
    const e = bin[0].get(3), hidden = old.locker === f.lockers.sensitive;
    need(b64(e.get(1)) === id && R.same(e.get(5)[0], old.link[0]) && e.get(5)[1] === old.link[1], 'the trash entry has another link');
    need(hidden ? e.get(2) === '' && e.get(4).length === 0 : e.get(2) === old.entry.get(2) && e.get(4).join() === old.entry.get(4).join(), hidden ? 'the trash shows the name of an item behind an extra lock' : 'the trash entry changed');
    need(c.get(7).some(x => b64(x) === id), 'the item ID was not retired');
    need(![...c.get(4).map(x => x.get(3)), ...c.get(5).map(x => x.get(4))].some(x => b64(x) === id), 'a permission or approval still names it');
    need(folderOf(v, v.store).get(1).every(x => x.get(4).every(i => b64(i) !== id)), 'a folder still names it');
    need(c.get(6).length === before.control.get(6).length && c.get(9) === before.control.get(9), 'the receipts or the approval number changed');
    for (const [k, gone] of [[4, 3], [5, 4]]) need(c.get(k).length === before.control.get(k).filter(x => b64(x.get(gone)) !== id).length, 'another permission or approval was lost');
  });
  await test('names are stored in one Unicode form', async () => {
    const q = request([{...rename, name: 'Café'}]), v = check(q, await send(q), before, {boxes: 4, items: 7, changed: [rename.item]});
    need(v.items.has('Café'), 'the name is not in NFC');
  });
  await test('two changes in one save', async () => {
    const q = request([edit, add]), v = check(q, await send(q), before, {boxes: 6, items: 8, changed: [edit.item]});
    need(current(v.items.get('Example bank'), 'Password') === 'Correct-made-up-9' && v.items.has('New site'), 'one of the changes is missing');
  });
  await test('save again on top of a save', async () => {
    need(runs.length, 'the first save must work first');
    const [, a, v1] = runs[0], q = request([{...edit, value: b64('Second-made-up-10')}], {boxes: {...f.store, ...a.boxes}, tip: a.tip, accepted: {tip: b64(base.tip), record: b64(before.at.raw)}});
    const v = check(q, await send(q), v1, {boxes: 5, items: 7, changed: [edit.item]});
    need(current(v.items.get('Example bank'), 'Password') === 'Second-made-up-10', 'the second password was not saved');
  });
  await test('first save by another device starts its own log', async () => {
    const q = request([edit], {device: f.writers.phone});
    check(q, await send(q), before, {boxes: 5, items: 7, changed: [edit.item], device: 'phone'});
  });
  await test('save in a vault whose extra lock is closed', async () => {
    const q = request([edit], {extraSecrets: {}});
    check(q, await send(q), before, {boxes: 5, items: 7, changed: [edit.item]});
  });
  const frozen = f.chainsAccepted.find(c => c.name === 'freeze, then reconcile').steps[0].box, frozenTip = Buffer.concat([R.u64(43n), sha384(un(frozen))]);
  for (const [name, q] of [
    ['a removed device', request([edit], {device: f.writers.removed})],
    ['a device whose ID does not match its keys', request([edit], {device: {...f.writers.laptop, id: f.writers.phone.id}})],
    ['a signing key that is not its own', request([edit], {device: {...f.writers.laptop, signingSeed: f.writers.phone.signingSeed}})],
    ['a frozen vault', request([edit], {tip: b64(frozenTip), boxes: {...f.store, [hex(sha384(un(frozen)))]: frozen}})],
    ['a locker whose extra lock is closed', request([{...add, locker: f.lockers.sensitive}], {extraSecrets: {}})],
    ['the wrong root', request([edit], {root: b64(Buffer.alloc(32, 7))})],
    ['an old tip', request([edit], {accepted: {tip: b64(base.tip), record: b64(before.at.raw)}, tip: f.accepted})],
    ['an item that does not exist', request([{...edit, item: b64(Buffer.alloc(32, 9))}])],
    ['deleting an item that does not exist', request([{do: 'delete', item: b64(Buffer.alloc(32, 9))}])],
    ['deleting an item whose lock is closed', request([{do: 'delete', item: pending}], {extraSecrets: {}})],
    ['a locker that does not exist', request([{...add, locker: b64(Buffer.alloc(32, 9))}])],
    ['an address with a path', request([{...add, destinations: ['https://new.example/login']}])],
    ['an address in capitals', request([{...add, destinations: ['New.example']}])],
    ['a value that is too large for any box', request([{...add, values: [{type: 4, label: 'Note', value: b64(Buffer.alloc(70000, 65))}]}])],
    ['no change at all', request([])],
    ['an unknown kind of change', request([{do: 'export', item: edit.item}])],
  ]) await test('refuse to save for ' + name, () => refused(q));
  await test('refuse to save when a box is damaged', async () => {
    const boxes = {...f.store}, k = hex(before.record.get(4)), x = un(boxes[k]); x[100] ^= 1; boxes[k] = b64(x);
    await refused(request([edit], {boxes}));
  });
  // Parts that a program may leave out. It then answers {"unsupported": true}.
  const part = (name, what, f) => test(what, () => f(async q => { const a = await send(q); if (a.unsupported === true) throw new NotBuilt(name); return a; }));
  const never = (name, what, q) => test('refuse to save: ' + what, async () => { const a = await send(await (typeof q === 'function' ? q() : q)); if (a.unsupported === true) throw new NotBuilt(name); need(a.refused === true && !a.boxes && !a.tip, 'saved. It must be refused'); });
  const ids = xs => xs.map(b64).sort().join();
  for (const [what, id, name] of [['an item', usable, undefined], ['an item behind an extra lock, with a new name', pending, 'Signing again']]) await part('the trash', 'restore ' + what + ' from the trash', async go => {
    const q = request([{do: 'delete', item: id}]), a = await go(q), gone = R.readVault({...base, store: {...f.store, ...a.boxes}, tip: un(a.tip), accepted: {tip: base.tip, record: before.at.raw}});
    const from = {...gone, at: R.follow({...base, store: {...f.store, ...a.boxes}, tip: un(a.tip), accepted: {tip: base.tip, record: before.at.raw}})};
    const again = request([{do: 'restore', item: id, name}], {boxes: {...f.store, ...a.boxes}, tip: a.tip, accepted: {tip: b64(base.tip), record: b64(before.at.raw)}});
    const v = check(again, await go(again), from, {boxes: 5, items: 7, control: true}), p = place(v, v.store, base.extra, id), was = place(before, f.store, base.extra, id);
    need(p && R.same(p.link[0], was.link[0]) && p.entry.get(2) === (name ?? was.entry.get(2)) && p.entry.get(4).join() === was.entry.get(4).join(), 'the item came back changed');
    need(!v.control.get(8).length && !v.control.get(7).length, 'the trash or the retired IDs still name it');
    need(![...v.control.get(4).map(x => x.get(3)), ...v.control.get(5).map(x => x.get(4))].some(x => b64(x) === id), 'an old permission came back');
  });
  await test('refuse to save: an item from an extra lock that comes back without a name', async () => {
    const a = await send(request([{do: 'delete', item: pending}])), b = await send(request([{do: 'restore', item: pending}], {boxes: {...f.store, ...a.boxes}, tip: a.tip})); if (b.unsupported === true) throw new NotBuilt('the trash'); need(b.refused === true && !b.boxes, 'saved. It must be refused');
  });
  await never('the trash', 'restore an item that is not in the trash', request([{do: 'restore', item: edit.item}]));
  const tree = v => folderOf(v, v.store).get(1), topFolder = b64(tree({...before, store: f.store}).find(x => !x.has(2)).get(1)), subFolder = b64(tree({...before, store: f.store}).find(x => x.has(2)).get(1));
  const folder = more => ({do: 'folder', name: 'Bank things', items: [], quiet: true, ...more}), withFolders = {boxes: 4, items: 7, folders: true};
  await part('folders', 'make a folder, then rename and fill another', async go => {
    let q = request([folder({parent: topFolder, items: [edit.item]})]), v = check(q, await go(q), before, withFolders), made = tree(v).find(x => x.get(3) === 'Bank things');
    need(tree(v).length === 3 && made && b64(made.get(2)) === topFolder && ids(made.get(4)) === edit.item, 'the new folder is wrong');
    q = request([folder({folder: subFolder, parent: topFolder, name: 'Live', items: [edit.item, usable]})]); v = check(q, await go(q), before, withFolders); made = tree(v).find(x => b64(x.get(1)) === subFolder);
    need(tree(v).length === 2 && made.get(3) === 'Live' && ids(made.get(4)) === [edit.item, usable].sort().join(), 'the folder was not changed');
    q = request([{do: 'remove-folder', folder: subFolder, quiet: true}]); v = check(q, await go(q), before, withFolders);
    need(tree(v).length === 1, 'the folder is still there');
  });
  for (const [what, c] of [['a folder inside itself', folder({folder: topFolder, parent: subFolder, name: 'Work'})], ['a change to a folder that does not exist', folder({folder: b64(Buffer.alloc(32, 9))})], ['a folder in a missing one', folder({parent: b64(Buffer.alloc(32, 9))})], ['a folder with an item that does not exist', folder({items: [b64(Buffer.alloc(32, 9))]})],
    ['a folder without its subfolder', {do: 'remove-folder', folder: topFolder}]]) await never('folders', what, request([c]));
  const seed = R.encode([1n, 6n, 30n, Buffer.from('12345678901234567890')]), withCode = v => ({...add, values: [...add.values, {type: 3, label: 'One-time code', value: b64(v)}]});
  await part('one-time codes', 'add a login with a one-time code', async go => {
    const q = request([withCode(seed)]), v = check(q, await go(q), before, {boxes: 5, items: 8}); need(v.items.get('New site').get(5).some(x => x[1] === 3n && x[3].equals(seed)), 'the code is missing');
  });
  await never('one-time codes', 'a one-time code that breaks the rules', request([withCode(R.encode([1n, 9n, 30n, Buffer.from('12345678901234567890')]))]));
  const passkey = more => ({do: 'passkey', locker: f.lockers.personal, name: 'Shop passkey', site: 'shop.example', origin: 'https://login.shop.example', userHandle: b64('user-77'), userName: 'sam@shop.example', displayName: 'Sam', types: ['ES256', 'Ed25519'], approved: true, ...more});
  await part('new passkeys', 'make two passkeys that share nothing', async go => {
    const made = []; for (let i = 0; i < 2; i++) { const q = request([passkey()]), a = await go(q); made.push(check(q, a, before, {boxes: 5, items: 8}).items.get('Shop passkey')); need(a.credential === b64(made[i].get(8).get(1)), 'the answer for the website names another credential'); }
    for (const x of made) { const p = x.get(8); need(x.get(4).join() === 'shop.example' && p.get(1).length === 32 && p.get(3).toString() === 'user-77' && p.get(5) === 'sam@shop.example' && p.get(6) === 'Sam' && R.keyType(p.get(4)) === 'ES256', 'the passkey is wrong');
      need(p.has(7) && p.get(7).subarray(0, 32).equals(p.get(7).subarray(32)), 'store one PRF seed twice'); }
    need([1, 4, 7].every(k => !R.same(made[0].get(8).get(k), made[1].get(8).get(k))), 'the two passkeys share a secret or an ID');
  });
  for (const [what, more] of [['a passkey for another site', {origin: 'https://evil.example'}], ['a passkey for a page without https', {origin: 'http://shop.example'}], ['a passkey that nobody approved', {approved: false}], ['a passkey of a type that the website did not list', {types: ['made-up']}]]) await never('new passkeys', what, request([passkey(more)]));
  const DATA = 'website data with passkeys', full = {credBlob: b64('made-up-small-data'), payments: true, verified: true};
  const madeWith = async (go, more) => { const q = request([passkey(more)]), a = await go(q), v = check(q, a, before, {boxes: 5, items: 8}); return [v.items.get('Shop passkey'), v, a]; };
  const following = (v, a, changes) => ({...request(changes), boxes: v.store, tip: a.tip, accepted: {tip: b64(base.tip), record: b64(before.at.raw)}, now: String(minute + 1n)});
  await part(DATA, 'make a passkey with small data that may confirm payments', async go => {
    const [x] = await madeWith(go, full); need(x.get(8).get(8)?.toString() === 'made-up-small-data' && x.get(8).get(10) === true && !x.get(8).has(9), 'the data or the payment mark is wrong');
    const [y] = await madeWith(go, {}); need(![8, 9, 10].some(k => y.get(8).has(k)), 'a plain passkey must not have them');
  });
  await part(DATA, 'replace the large data and keep everything else', async go => {
    const [x, v, a] = await madeWith(go, full), value = Buffer.alloc(32768, 7), id = b64(x.get(1)), q = following(v, a, [{do: 'passkey-data', item: id, value: b64(value), approved: true}]), c = await go(q); need(!c.refused, 'refused: ' + c.why);
    const now = {...base, store: {...q.boxes, ...c.boxes}, tip: un(c.tip), accepted: {tip: un(a.tip), record: v.at.raw}}, y = R.readVault(now).items.get('Shop passkey');
    need(y.get(8).get(9)?.equals(value), 'the large data is wrong'); R.passkeyEdit(x, y); need([5, 6].every(k => x.get(8).get(k) === y.get(8).get(k)), 'the names changed'); need(y.get(3) === x.get(3) + 1n, 'security revision did not rise by one');
  });
  for (const [what, more] of [['small data that is too large', {credBlob: b64(Buffer.alloc(1025, 1))}], ['empty small data', {credBlob: ''}], ['a passkey for payments when the person was not verified', {payments: true, verified: false}]]) await never(DATA, what, request([passkey(more)]));
  const large = more => ({do: 'passkey-data', item: ID('Passkey for bank.example'), value: b64('x'), approved: true, ...more});
  for (const [what, more] of [['large data that is too large', {value: b64(Buffer.alloc(32769, 1))}], ['large data that nobody approved', {approved: false}], ['large data for a login', {item: ID('Example bank')}]]) await never(DATA, what, request([large(more)]));

  const DETAILS = 'cards, addresses and documents', details = (kind, fields, more) => ({do: 'add', locker: f.lockers.personal, name: 'My details', kind, destinations: [], values: Object.entries(fields).map(([label, value]) => ({type: 8, label, value: b64(value)})), ...more});
  for (const [what, kind, fields] of [['a card', 6, {number: '4111111111111111', fullName: 'Sam Example', verificationNumber: '123', pin: '0000', expiryDate: '2030-12'}], ['an address', 7, {fullName: 'Zoë Example', streetAddress: '1 Main Street\nUnit 2', city: 'Ottawa', country: 'CA'}], ['an identity document', 8, {documentType: 'passport', documentNumber: 'X0000000', birthDate: '1990-02-28'}]])
    await part(DETAILS, 'add ' + what, async go => { const q = request([details(kind, fields)]), x = check(q, await go(q), before, {boxes: 5, items: 8}).items.get('My details'), got = R.standardFields(x.get(2), x.get(5)); need(Number(x.get(2)) === kind && got.size === Object.keys(fields).length && Object.entries(fields).every(([k, v]) => got.get(k) === v), 'the fields are wrong'); });
  for (const [what, c] of [['a card number with spaces', details(6, {number: '4111 1111 1111 1111'})], ['a card with an unknown field', details(6, {cvv: '123'})], ['a card that expires in month 13', details(6, {expiryDate: '2030-13'})], ['an address with a country name', details(7, {country: 'Canada'})], ['a date that does not exist', details(8, {birthDate: '2026-02-29'})], ['a login with a standard field', details(1, {number: '4111111111111111'})]]) await never(DETAILS, what, request([c]));
  // Applications. Each change raises or keeps the activation as the format says.
  const appID = b64(before.control.get(3)[0].get(1)), build = b64(Buffer.alloc(48, 5)), apps = {boxes: 4, items: 7, control: true}, application = (phase, more) => ({do: 'application', app: appID, phase, quiet: true, ...more}), listedApp = (v, id = appID) => v.control.get(3).find(x => b64(x.get(1)) === id);
  const next = (q, a, v) => [{...v, at: v.at}, {boxes: v.store, tip: a.tip, accepted: {tip: b64(base.tip), record: b64(before.at.raw)}}];
  await part('applications', 'suspend an application and start it again', async go => {
    let from = before, more = {}, v;
    for (const [phase, activation] of [[4, 1n], [2, 1n], [3, 2n]]) { const q = request([application(phase)], more), a = await go(q); v = check(q, a, from, apps); need(listedApp(v).get(4) === BigInt(phase) && listedApp(v).get(5) === activation, `phase ${phase} needs activation ${activation}`); [from, more] = next(q, a, v); }
  });
  await part('applications', 'add an application and give it a permission', async go => {
    const id = b64(Buffer.alloc(32, 77)), steps = [application(1, {app: id, name: 'Report agent', measurement: build}), application(2, {app: id}), application(3, {app: id}), {do: 'permit', app: id, item: edit.item, action: 1, expires: String(minute + 500n), perHour: 5, quiet: true}, {do: 'approve', app: id, item: edit.item, action: 8, digest: build, expires: String(minute + 60n), quiet: true}];
    let from = before, more = {}, v, a;
    for (const c of steps) { const q = request([c], more); a = await go(q); v = check(q, a, from, apps); [from, more] = next(q, a, v); }
    const p = v.control.get(4).find(x => b64(x.get(2)) === id), o = v.control.get(5).at(-1), app = listedApp(v, id), epoch = v.record.get(6), rev = v.items.get('Example bank').get(3);
    need(app.get(5) === 1n && p && p.get(4) === 1n && p.get(5) === minute + 500n && p.get(6) === 5n && p.get(7) === rev && p.get(8) === 1n && p.get(9) === epoch, 'the permission is wrong');
    need(o.get(1) === before.control.get(9) && v.control.get(9) === o.get(1) + 1n && o.get(5) === 8n && b64(o.get(6)) === build && o.get(8) === rev && o.get(9) === 1n && o.get(10) === epoch && new Set(o.get(2)).size > 8, 'the approval is wrong');
    const q = request([application(1, {app: id, measurement: b64(Buffer.alloc(48, 6))})], more); v = check(q, await go(q), from, apps);
    need(listedApp(v, id).get(4) === 1n && ![...v.control.get(4).map(x => x.get(2)), ...v.control.get(5).map(x => x.get(3))].some(x => b64(x) === id), 'a new build must start again without permissions');
  });
  const permit = more => ({do: 'permit', app: appID, item: edit.item, action: 1, expires: String(minute + 500n), ...more});
  for (const [what, c] of [['a standing permission to export', permit({action: 8})], ['a permission for a passkey', permit({item: ID('Passkey for bank.example')})], ['a permission for an unknown application', permit({app: b64(Buffer.alloc(32, 9))})], ['a permission that has expired', permit({expires: String(minute)})],
    ['an approval for a passkey', {...permit({item: ID('Passkey for bank.example')}), do: 'approve', digest: build}], ['an application that skips its approval', application(2)], ['a new application that is active at once', application(3, {app: b64(Buffer.alloc(32, 9)), name: 'New', measurement: build})]]) await never('applications', what, request([c]));
  const hosts = {tip: f.hosts.vault.tip, boxes: {...f.store, ...Object.fromEntries(f.hosts.vault.boxes.map(x => [hex(sha384(un(x))), x]))}};
  await never('applications', 'a permission for a suspended application', request([permit({app: f.hosts.suspended})], hosts));
  await part('applications', 'retire an application for good', async go => {
    const q = request([application(5)]), a = await go(q), v = check(q, a, before, apps); need(listedApp(v).get(4) === 5n, 'it is not retired');
    for (const phase of [1, 2, 3]) need((await go(request([application(phase)], {boxes: v.store, tip: a.tip}))).refused === true, 'a retired application came back');
  });
  // Rules for services: web requests, temporary logins, scheduled changes.
  const VS = f.services, SV = {tip: VS.vault.tip, boxes: {...f.store, ...Object.fromEntries(VS.vault.boxes.map(x => [hex(sha384(un(x))), x]))}, accepted: {tip: b64(base.tip), record: b64(before.at.raw)}}, RULES = 'rules for services';
  const svcState = {...base, store: SV.boxes, tip: un(SV.tip), accepted: {tip: base.tip, record: before.at.raw}}, svc = {...R.readVault(svcState), at: R.follow(svcState)}, idIn = n => b64(svc.items.get(n).get(1)), four = {boxes: 4, items: svc.items.size, control: true};
  const webRule = more => ({do: 'web-rule', app: VS.app, item: VS.items.customers, requests: [['GET', 'crm.example', '/people/', 1], ['DELETE', 'crm.example', '/people/', 2]], where: [2, 'User name', 'Password'], headers: ['x-made-up'], quiet: true, ...more});
  const loginRule = more => ({do: 'login-rule', app: VS.app, item: VS.items.customers, role: 'orders_read', minutes: 60, most: 2, endedBy: 'host', quiet: true, ...more}), turning = more => ({do: 'rotation', item: idIn('Orders database admin'), label: 'Password', every: '43200', next: String(minute + 10n), quiet: true, ...more});
  // Everything in the control box but the listed fields must stay as it was.
  const only = (v, from, ...keys) => { for (const k of new Set([...v.control.keys(), ...from.control.keys()])) if (!keys.includes(k)) need(R.same(R.encode(v.control.get(k) ?? []), R.encode(from.control.get(k) ?? [])), `field ${k} of the control box changed too`); };
  const ruleIn = (v, k, item, app = VS.app) => (v.control.get(k) ?? []).find(x => b64(x.get(1)) === item && (k === 11 || b64(x.get(2)) === app));
  await part(RULES, 'set up web requests and take them away again', async go => {
    const q = request([webRule()], SV), a = await go(q), v = check(q, a, svc, four), r = ruleIn(v, 13, VS.items.customers); only(v, svc, 13);
    need(r && v.control.get(13).length === svc.control.get(13).length + 1 && R.same(R.encode(r.get(3)), R.encode([['GET', 'crm.example', '/people/', 1n], ['DELETE', 'crm.example', '/people/', 2n]])) && R.same(R.encode(r.get(4)), R.encode([2n, 'User name', 'Password'])) && r.get(5).join() === 'x-made-up', 'the rule is another one');
    let [from, more] = next(q, a, v); const s = request([webRule({requests: [['GET', 'crm.example', '/people/', 2]], headers: []})], more), b = await go(s), w = check(s, b, from, four), x = ruleIn(w, 13, VS.items.customers); need(w.control.get(13).length === v.control.get(13).length && x.get(3).length === 1 && !x.has(5), 'the same service and item have one rule'); [from, more] = next(s, b, w);
    const t = request([{do: 'remove-rule', rule: 'web', app: VS.app, item: VS.items.customers, quiet: true}], more), z = check(t, await go(t), from, four); need(!ruleIn(z, 13, VS.items.customers), 'the rule is still there'); only(z, svc);
  });
  await part(RULES, 'set up temporary logins and a scheduled change', async go => {
    const q = request([loginRule(), turning()], SV), v = check(q, await go(q), svc, four), r = ruleIn(v, 12, loginRule().item), t = ruleIn(v, 11, turning().item); only(v, svc, 11, 12);
    need(r?.get(3) === 'orders_read' && r.get(4) === 60n && r.get(5) === 2n && r.get(6) === 2n, 'the rule for logins is wrong'); need(t?.get(2) === 'Password' && t.get(3) === 43200n && t.get(4) === minute + 10n, 'the scheduled change is wrong');
  });
  await part(RULES, 'a permission that needs a yes each time', async go => { for (const [action, askFirst] of [[13, true], [12, false], [4, true]]) { const c = {do: 'permit', app: VS.app, item: VS.items.customers, action, askFirst, expires: String(minute + 500n), quiet: true}, q = request([c], SV), v = check(q, await go(q), svc, four), p = v.control.get(4).find(x => b64(x.get(2)) === c.app && b64(x.get(3)) === c.item && x.get(4) === BigInt(action)); only(v, svc, 4); need(p && p.has(10) === askFirst, 'the permission is wrong'); } });
  const namesItem = (v, id) => [...[11, 12, 13].flatMap(k => (v.control.get(k) ?? []).map(x => x.get(1))), ...v.control.get(4).map(x => x.get(3)), ...v.control.get(5).map(x => x.get(4)), ...(v.control.get(14) ?? []).map(x => R.parse(x.get(3))[1])].some(x => b64(x) === id);
  await part(RULES, 'an item takes its rules and questions with it', async go => { for (const n of ['Payments', 'Orders database admin', 'Mail service', 'Receipt signing']) { const id = idIn(n), q = request([{do: 'delete', item: id}], SV), v = check(q, await go(q), svc, {boxes: 5, items: svc.items.size - 1, changed: [id], control: true}); need(namesItem(svc, id) && !namesItem(v, id), 'a rule, permission or question still names ' + n); } });
  await part(RULES, 'a new build ends its open questions', async go => { const c = application(1, {app: VS.app, measurement: b64(Buffer.alloc(48, 6))}), q = request([c], SV), v = check(q, await go(q), svc, four); need(![...v.control.get(4), ...(v.control.get(14) ?? [])].some(x => b64(x.get(2)) === VS.app) && v.control.get(14)?.length === 1, 'a permission or question of the old build is still there, or one of another application is gone'); });
  for (const [what, c] of [['a web request to an address that the item does not have', webRule({requests: [['GET', 'evil.example', '/', 1]]})], ['a path with a way up', webRule({requests: [['GET', 'crm.example', '/people/../', 1]]})], ['an unknown method', webRule({requests: [['TRACE', 'crm.example', '/', 1]]})], ['a rule without a request', webRule({requests: []})], ['a cookie among the free headers', webRule({headers: ['cookie']})],
    ['a secret that the item does not have', webRule({where: [1, 'API key', 'authorization', '']})], ['a rule for an unknown application', webRule({app: b64(Buffer.alloc(32, 9))})], ['logins for longer than a day', loginRule({minutes: 1441})], ['logins without a role', loginRule({role: ''})], ['a scheduled change of a value that is not there', turning({label: 'PIN'})], ['a rule that is not there, taken away', {do: 'remove-rule', rule: 'web', app: VS.app, item: VS.items.mail}]]) await never(RULES, what, request([c], SV));
  // Where the register and the stores are.
  const at = {boxes: 4, items: 7, control: true}, s3 = {do: 'place', id: b64(Buffer.alloc(32, 88)), role: 2, type: 7, address: 'https://s3.example/bucket/vault', quiet: true}, inUse = R.placesOf(before.control).find(x => b64(x.get(1)) === f.providers.first);
  const listed = (v, id) => R.placesOf(v.control).find(x => b64(x.get(1)) === id), gone = id => ({do: 'remove-place', id, quiet: true});
  await part('several stores', 'list a store and take it off the list again', async go => {
    const q = request([s3]), a = await go(q), v = check(q, a, before, at); R.checkPlaces(before.control, v.control, v.record); const x = listed(v, s3.id); need(x?.get(2) === 2n && x.get(3) === 7n && x.get(4) === s3.address, 'the place is wrong'); need(R.same(R.encode(v.record.get(14)), R.encode(before.record.get(14))), 'listing a store must not start using it');
    const [from, more] = next(q, a, v), r = request([gone(s3.id)], more), w = check(r, await go(r), from, at); need(!listed(w, s3.id) && R.placesOf(w.control).length === R.placesOf(before.control).length, 'the list is wrong');
  });
  for (const [what, c] of [['a store in use at another address', {...s3, id: f.providers.first, type: Number(inUse.get(3)), address: 'https://evil.example/vault.git'}], ['a list without a store in use', gone(f.providers.first)], ['a list without the register', gone(b64(before.record.get(5)))], ['a store without an address', {...s3, address: ''}], ['a store of an unknown type', {...s3, type: 9}]]) await never('several stores', what, request([c]));
  for (const c of f.placesRefused) await test('stop when another device lists a ' + c.name, async () => refused(request([rename], {tip: c.tip, boxes: {...f.store, ...Object.fromEntries(c.boxes.map(x => [hex(sha384(un(x))), x]))}, accepted: {tip: b64(base.tip), record: b64(before.at.raw)}})));
  await test('keep fields that this version does not know', async () => {
    const x = f.contentsAccepted.find(c => c.name.startsWith('a new field')), store = {...f.store, ...Object.fromEntries(x.boxes.map(b => [hex(sha384(un(b))), b]))}, now = {...base, store, tip: un(x.tip), accepted: {tip: base.tip, record: before.at.raw}};
    const from = {...R.readVault(now), at: R.follow(now)}, more = {boxes: store, tip: x.tip, accepted: {tip: b64(base.tip), record: b64(before.at.raw)}};
    let q = request([{...edit, value: b64('Correct-made-up-9')}], more), v = check(q, await send(q), from, {boxes: 5, items: 7, changed: [edit.item]}); need(v.items.get('Example bank').get(70) === 'later', 'a field of the item was dropped');
    q = request([{do: 'delete', item: usable}], more); v = check(q, await send(q), from, {boxes: 6, items: 6, changed: [usable], control: true, folders: true}); need(v.control.get(64) === 1n, 'a field of the control box was dropped');
  });
  finish('Saving', results, [
    'Files are tested by test-app.mjs, sharing by test-features.mjs, and changes that need approvals by test-change.mjs.',
    'Not tested: the order of uploads. test-team.mjs tests a refused swap in a whole app.',
    'Passing does NOT mean that the client is secure. Use made-up data only until a person who knows security has reviewed it.'], data);
}
