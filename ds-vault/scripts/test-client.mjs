// Tests a client against the published test data.
//   node test-client.mjs [--group core|reading|opening|all] [--data format.json] -- <program> [arguments]
// Cases run in random order and carry no names, so a client can't tell which
// ones it should refuse.
import {readFileSync} from 'node:fs';
import {ask, b64, findData, finish, loadReader, need, options, sha384, suite, un} from './common.mjs';

const {flags, command} = options(process.argv.slice(2)), group = flags.group ?? 'all';
if (!command.length || !['core', 'reading', 'opening', 'all'].includes(group)) {
  console.error('usage: node test-client.mjs [--group core|reading|opening|all] [--data format.json] -- <program> [arguments]');
  process.exit(2);
}
const data = findData(flags.data), f = JSON.parse(readFileSync(data, 'utf8')), cases = [];
const core = group === 'core';
const R = core && await loadReader(data);
const add = (kind, name, request, check) => { if (group === 'all' || group === kind || (core && kind === 'reading')) cases.push({name: `${kind}: ${name}`, request, check}); };
const refuse = a => need(a.refused === true, 'accepted. It must be refused');
const answers = want => a => {
  need(!a.refused, 'refused: ' + String(a.why ?? 'no reason given').slice(0, 160));
  for (const [k, v] of Object.entries(want)) need(a[k] === v, `${k} is ${JSON.stringify(a[k])}, not ${JSON.stringify(v)}`);
};
const flip = (s, i) => { const x = un(s); x[i < 0 ? x.length + i : i] ^= 1; return b64(x); };
const tipAt = (n, box) => { const x = Buffer.alloc(56); x.writeBigUInt64BE(BigInt(n)); sha384(un(box)).copy(x, 8); return b64(x); };
const boxesOf = xs => Object.fromEntries(xs.map(x => [sha384(un(x)).toString('hex'), x]));

// ---- Reading: sections 1 to 6 and 11 ----
const tip42 = b64(un(f.register).subarray(8));
const base = {vault: f.vault, root: f.root, accepted: {tip: f.accepted, record: f.acceptedRecord}, tip: tip42, boxes: f.store};
const open = (more = {}) => ({op: core ? 'inventory' : 'open', ...base, extraSecrets: {[f.lockers.sensitive]: f.extraSecret}, ...more});
const follow = more => ({op: 'follow', ...base, ...more});
const contents = (count, closed, names, expected = {number: '42', recordDigest: f.expected.recordDigest}) => a => {
  answers(expected)(a);
  need(Array.isArray(a.items) && a.items.length === count, `${a.items?.length} items, not ${count}`);
  need(Array.isArray(a.closed) && a.closed.join() === closed, 'closed lockers are ' + JSON.stringify(a.closed));
  for (const n of names) need(a.items.some(i => i.name === n), 'missing item ' + n);
  const v = a.items.find(i => i.name === 'Example bank')?.values?.find(v => v.label === 'Password')?.value;
  need(v !== undefined && un(v).toString() === f.expected.password, 'wrong password for the example item');
};
// Compare by stable ID, with no item values or display names in the response.
function inventory(q) {
  const expected = R.readInventory({root: un(q.root), vault: un(q.vault), store: q.boxes, tip: un(q.tip),
    accepted: {tip: un(q.accepted.tip), record: un(q.accepted.record)},
    extra: id => q.extraSecrets[b64(id)] && un(q.extraSecrets[b64(id)])});
  return a => {
    answers({number: String(expected.number), recordDigest: b64(expected.recordDigest)})(a);
    need(Object.keys(a).sort().join() === 'closed,items,number,recordDigest', 'unexpected inventory fields');
    need(JSON.stringify(a.closed) === JSON.stringify(expected.closed), 'closed lockers');
    need(Array.isArray(a.items) && a.items.length === expected.items.length, 'inventory count');
    const byID = new Map(a.items.map(i => [i.id, i]));
    for (const item of expected.items) {
      const i = byID.get(b64(item.id));
      need(i && Object.keys(i).sort().join() === 'digest,id,kind,version', 'missing item or unexpected fields');
      need(i.kind === Number(item.kind) && i.version === String(item.version) && i.digest === b64(item.digest), 'wrong inventory entry');
    }
  };
}
function readable(name, q, check) {
  add('reading', name, q, core ? inventory(q) : check);
}
readable('whole vault', open(), contents(7, '', ['Release signing', 'House papers']));
readable('extra lock stays closed without its secret', open({extraSecrets: {}}), contents(6, 'Sensitive', ['House papers']));
add('reading', 'wrong root', open({root: flip(f.root, 0)}), refuse);
add('reading', 'wrong extra secret', open({extraSecrets: {[f.lockers.sensitive]: flip(f.extraSecret, 0)}}), refuse);
for (const [address, x] of Object.entries(f.store)) {
  // Opening a vault needn't fetch log pages (kind 6), file pieces (kind 8) or
  // the entry that this device accepted before.
  if ([6, 8].includes(un(x)[5]) || address === un(f.accepted).subarray(8).toString('hex')) continue;
  const {[address]: gone, ...rest} = f.store;
  add('reading', 'box with one bit changed', open({boxes: {...f.store, [address]: flip(x, -1)}}), refuse);
  add('reading', 'box missing', open({boxes: rest}), refuse);
}
const cover = (box, more) => ({op: 'cover', key: f.expected.coverKey, vault: f.vault, version: '7', box, ...more});
const address7 = Object.keys(f.store).find(a => un(f.store[a])[5] === 1), sheet = f.store[address7];
add('reading', 'cover sheet alone', cover(sheet), a => { answers({})(a); need(a.ok === true, 'expected {"ok": true}'); });
add('reading', 'cover sheet at another version', cover(sheet, {version: '8'}), refuse);
add('reading', 'cover sheet cut short', cover(b64(un(sheet).subarray(0, -1))), refuse);
for (const i of [0, 4, 5, 6, 7, 8, 40, -1]) add('reading', `cover sheet with byte ${i} changed`, cover(flip(sheet, i)), refuse);
for (const x of f.refuse) add('reading', 'cover sheet, ' + x.name, cover(x.box), refuse);
const next = o => ({root: f.root, tip: tipAt(43, o.box), boxes: {...f.store, ...boxesOf([o.box])}, ...o.root !== f.root && {newRoot: o.root}});
for (const o of f.nextAccepted) add('reading', 'next entry, ' + o.name, follow(next(o)), answers({number: '43'}));
for (const o of f.nextRefused) add('reading', 'next entry, ' + o.name, follow(next(o)), refuse);
const known = {tip: tip42, record: core ? b64(R.follow({root: un(f.root), vault: un(f.vault), tip: un(tip42),
  accepted: {tip: un(f.accepted), record: un(f.acceptedRecord)}, store: f.store}).raw) : undefined};
readable('same accepted tip on a second sync', open({accepted: known}), contents(7, '', ['Release signing', 'House papers']));
const cleanup = f.nextAccepted.find(x => x.name === 'clean up');
readable('same cover after cleanup', open({...next(cleanup), accepted: known}), contents(7, '', ['Release signing', 'House papers'], {number: '43'}));
const chain = c => {
  const boxes = c.steps.map(s => s.box), first = c.creates ? 0 : 42, last = c.steps.at(-1).root;
  return follow({vault: c.vault, root: c.steps[0].root, accepted: c.creates ? undefined : base.accepted, tip: tipAt(first + boxes.length, boxes.at(-1)),
    boxes: {...c.creates ? {} : f.store, ...boxesOf(boxes)}, ...last !== c.steps[0].root && {newRoot: last}});
};
for (const c of f.chainsAccepted) add('reading', 'history, ' + c.name, chain(c), answers({number: String((c.creates ? 0 : 42) + c.steps.length)}));
for (const c of f.chainsRefused) add('reading', 'history, ' + c.name, chain(c), refuse);
for (const c of f.readers.accepted) add('reading', 'readers, ' + c.name, chain(c), answers({number: String(42 + c.steps.length)}));
for (const c of f.readers.refused) add('reading', 'readers, ' + c.name, chain(c), refuse);
const steps = f.away.steps, awayTo = (device, i, more) => follow({device, tip: tipAt(43 + i, steps[i].box), boxes: {...f.store, ...boxesOf(steps.map(s => s.box))}, ...more});
add('reading', 'kept device takes the new root', awayTo(f.away.desktop, 1), answers({number: '44', root: steps[1].root}));
add('reading', 'device away for two root changes', awayTo(f.away.desktop, 3), answers({number: '46', root: steps[3].root}));
add('reading', 'stolen device left off the list', awayTo(f.away.stolen, 3), refuse);
// A device with only the root, as after typing in a recovery kit.
const freshTo = (root, more) => awayTo(undefined, 3, {root, accepted: undefined, ...more});
add('reading', 'no history, and a root that was made later', freshTo(steps[3].root), answers({number: '46', root: steps[3].root}));
add('reading', 'no history, and older entries cleaned up', follow({accepted: undefined}), answers({number: '42', recordDigest: f.expected.recordDigest}));
add('reading', 'no history, and a root that was replaced', freshTo(steps[1].root), refuse);
add('reading', 'no history, and another root', follow({accepted: undefined, root: flip(f.root, 3)}), refuse);
for (const o of f.startRefused) add('reading', 'no history, ' + o.name, follow({accepted: undefined, root: o.root, tip: tipAt(43, o.box), boxes: {...f.store, ...boxesOf([o.box])}}), refuse);
// Real saves by a live device, with one fault in the contents.
const holding = c => open({tip: c.tip, boxes: {...f.store, ...boxesOf(c.boxes)}});
for (const c of f.duplicateNames) readable('same display name: ' + c.name, holding(c), a => {
  answers({number: '43'})(a);
  const matches = a.items.filter(i => i.name === c.name);
  need(a.items.length === 7 && new Set(a.items.map(i => i.id)).size === 7 &&
    matches.length === 2 && matches.some(i => i.id === f.expected.itemID), 'lost or merged items with the same name');
});
if (core) readable('one secret changed in a mixed vault', holding(f.mixedSave));
for (const c of f.contentsAccepted) readable('contents, ' + c.name, holding(c), a => { answers({number: '43'})(a); need(a.items?.length === 7, 'an item is missing'); });
// Storage that answers with another genuine box, sealed with the same key and number. Only the digest shows it.
const [swapFrom, swapTo] = [f.contentsAccepted[0], f.contentsAccepted.at(-1)];
swapFrom.boxes.forEach((x, i) => add('reading', `storage swaps the ${['item', 'book', 'cover sheet', 'entry'][i]} for another real one`, open({tip: swapFrom.tip,
  boxes: {...f.store, ...boxesOf(f.contentsAccepted.flatMap(c => c.boxes)), [Object.keys(boxesOf([x]))[0]]: swapTo.boxes[i + 1]}}), refuse));
for (const c of f.contentsRefused) add('reading', 'contents, ' + c.name, holding(c), refuse);
add('reading', 'handover that holds another root', follow({device: f.away.desktop, tip: tipAt(43, f.away.wrongRoot), boxes: {...f.store, ...boxesOf([f.away.wrongRoot])}}), refuse);
add('reading', 'tip that leads nowhere', follow({tip: b64(Buffer.concat([un(tipAt(43, f.fork.box)).subarray(0, 8), Buffer.alloc(48, 7)]))}), refuse);
add('reading', 'rollback', {later: true, tip: f.accepted}, refuse);
add('reading', 'fork', {later: true, tip: f.fork.tip, boxes: {...f.store, ...boxesOf([f.fork.box])}}, refuse);
add('reading', 'nothing new', {later: true, tip: tip42}, answers({number: '42'}));

// ---- Opening: sections 7 to 10 ----
const unlock = more => ({op: 'unlock', box: f.unlock.box, password: f.unlock.password, deviceSecret: f.unlock.deviceSecret, ...more});
add('opening', 'password and device', unlock(), answers({secret: f.root}));
add('opening', 'wrong password', unlock({password: f.unlock.password + ' '}), refuse);
add('opening', 'password typed in another Unicode form', unlock({password: f.unlock.password.normalize('NFD')}), answers({secret: f.root}));
const weak = un(f.unlock.box); weak.writeUInt32BE(1024, 136);
add('opening', 'weak password settings', unlock({box: b64(weak)}), refuse);
for (const x of f.unlockRefused) add('opening', 'unlock box, ' + x.name, unlock({box: x.box, password: x.password}), refuse);
add('opening', 'wrong device', unlock({deviceSecret: flip(f.unlock.deviceSecret, 0)}), refuse);
add('opening', 'altered unlock box', unlock({box: flip(f.unlock.box, 10)}), refuse);
add('opening', 'extra lock on a device', {op: 'unlock', box: f.extraUnlock.box, deviceSecret: f.extraUnlock.deviceSecret}, answers({secret: f.extraSecret}));
const kit = (target, halves) => ({op: 'kit', target, halves});
add('opening', 'recovery kit', kit('root', f.kit), answers({secret: f.root}));
add('opening', 'recovery kit, halves swapped and in lower case', kit('root', [...f.kit].reverse().map(x => x.toLowerCase().replaceAll('-', ' '))), answers({secret: f.root}));
add('opening', 'lock kit', kit('lock', f.lockKit), answers({secret: f.extraSecret}));
for (const x of f.kitRefused) add('opening', 'recovery kit, ' + x.name, kit('root', x.halves), refuse);
const LETTERS = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
add('opening', 'half with a changed spare bit', kit('root', [f.kit[0].replace(/.$/, c => LETTERS[LETTERS.indexOf(c) ^ 1]), f.kit[1]]), refuse);
add('opening', 'one half twice', kit('root', [f.kit[0], f.kit[0]]), refuse);
add('opening', 'halves of two kits', kit('root', [f.kit[0], f.lockKit[1]]), refuse);
add('opening', 'lock kit used as a root kit', kit('root', f.lockKit), refuse);
add('opening', 'mistyped half', kit('root', [f.kit[0].replace(/.$/, c => c === '0' ? '1' : '0'), f.kit[1]]), refuse);
const P = f.pairing, pair = more => ({op: 'pair', message: P.message, sponsorID: P.sponsorID, vault: f.vault, deviceID: P.deviceID, deviceSeed: P.deviceSeed, pairingSecret: P.pairingSecret, ...more});
add('opening', 'pairing', pair(), answers({root: f.root, tip: tip42}));
add('opening', 'pairing without the camera secret', pair({pairingSecret: b64(Buffer.alloc(32))}), refuse);
add('opening', 'pairing from another sponsor', pair({message: P.otherSponsor}), refuse);
add('opening', 'pairing for another vault', pair({vault: flip(f.vault, 0)}), refuse);
for (const i of [5, 70]) add('opening', 'pairing with half of the private key', pair({deviceSeed: flip(P.deviceSeed, i)}), refuse);
const V = f.delivery, now = '1788000000', receive = more => ({op: 'receive', message: V.message, senderKey: V.senderKey, recipientKey: V.recipientKey, recipientSeed: V.recipientSeed, now, ...more});
add('opening', 'delivery', receive(), answers({itemID: f.expected.itemID}));
add('opening', 'delivery after it expired', receive({now: '99999999999'}), refuse);
add('opening', 'delivery from another sender', receive({senderKey: V.otherKey}), refuse);
add('opening', 'delivery without X25519', receive({message: V.withoutX25519}), refuse);
add('opening', 'delivery that cancels X25519', receive({message: V.zeroX25519}), refuse);
add('opening', 'delivery with another item in its place', receive({message: V.swappedItem}), refuse);
add('opening', 'altered delivery', receive({message: flip(V.message, -1)}), refuse);

const {test, results} = suite();
// Some cases start from entry 42, whose record the client must return first.
const start = await ask(command, follow({}));
await test('reading: the current record', () => {
  answers({number: '42', recordDigest: f.expected.recordDigest})(start);
  need(typeof start.record === 'string', 'the answer has no record');
  if (core) need(start.record === known.record, 'wrong accepted record');
  else known.record = start.record;
});
for (let i = cases.length - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); [cases[i], cases[j]] = [cases[j], cases[i]]; }
for (const c of cases) {
  if (c.request.later) { const {later, ...more} = c.request; c.request = follow({...more, accepted: known}); }
  await test(c.name, async () => c.check(await ask(command, c.request, {timeout: 120000})));
}
finish(`Client, group ${group}`, results, [
  'Passing means that the client reads and refuses what these cases cover. It does NOT mean that the client is secure.',
  'This tester covers reading and opening only. Use the others for saving, whole apps, changes with approvals, several devices and features.',
  'Use made-up data only until a person who knows security has reviewed the client.'], data);
