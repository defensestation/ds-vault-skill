// Checks the test file with reader.mjs. Independent of the Go fixture generator.
import {readFileSync} from 'node:fs';
import {createCipheriv} from 'node:crypto';
import {paymentMessage, newPasskeyMessage, standardFields, encode, every, tlv, fileEntry, openRaw, openItem, context, serviceHeader, previousOf, envelope, heldParts, readersOf, connection, measurementOf, serviceKeys, openFrame, keyID, requestDigest, unwrapDataKey, checkRotation, loginTag, loginName, readLogin, overdue, judge, secretHeader, clean, askedDigest, checkYes, readCard, readLetter, mustAsk, placesOf, checkPlaces, certified, codeAt, un, cat, u32, u64, same, zero, need, digest, hash, kdf, unseal, parse, bytes, num, text, list, link, map, shape, req, opt, ordered, KIND, header, body, openBox, itemBody, pieceCount, readFile, passkeyEdit, signInMessage, verifySignIn, prf, noPasskey, verify, decapsulate, listed, keyDigest, deviceID, recordOf, checkEntry, checkFirst, openSlotOf, readTip, follow, freshTip, readLog, checkLocks, readVault, unlock, half, joinKit, lockerFor, receive, pair, readDealing, takeShare, takeRelease, rootFrom, currentDealing, readNotice, mayRelease} from './reader.mjs';

const file = JSON.parse(readFileSync(process.argv[2], 'utf8'));

// ---- Tests ----
let passed = 0;
const ok = (name, f) => { try { need(f() !== false, 'wrong result'); passed++; } catch (e) { console.error(`FAILED: ${name}: ${e.message}`); process.exitCode = 1; } };
// A refusal must come from the named check, not from an accident elsewhere.
const no = (name, why, f) => {
  try { f(); } catch (e) {
    if (e.message.includes(why)) { passed++; return; }
    console.error(`FAILED: ${name}: refused for another reason: ${e.message}`); process.exitCode = 1; return;
  }
  console.error(`FAILED: ${name}: accepted`); process.exitCode = 1;
};
const auth = 'authenticate data', E = file.expected;
const base = {root: un(file.root), vault: un(file.vault), store: file.store, extra: un(file.extraSecret),
  accepted: {tip: un(file.accepted), record: un(file.acceptedRecord)}, tip: un(file.register).subarray(8)};
const flip = (x, i) => { const y = Buffer.from(x); y[i < 0 ? y.length + i : i] ^= 1; return y; };
const value = (item, label) => item.get(5).find(v => v[2] === label)[3].toString();

ok('whole vault opens', () => {
  const v = readVault(base);
  need(v.items.size === 7 && v.closed.length === 0, 'items');
  need(value(v.items.get('Example bank'), 'Password') === E.password, 'password');
  need(v.items.get('Release signing').get(6).get(2).toString() === E.handle, 'handle');
});
ok('extra lock stays closed with only the root', () => {
  const v = readVault({...base, extra: undefined});
  return v.closed.join() === 'Sensitive' && !v.items.has('Release signing') && v.items.size === 6;
});
ok('published digests match', () => same(hash('record', follow(base).raw), un(E.recordDigest)) &&
  same(hash('root', cat(un(file.vault), base.root)), un(E.rootCommitment)) && same(kdf(base.root, 'cover', un(file.vault), 32), un(E.coverKey)));
no('wrong extra secret', auth, () => readVault({...base, extra: flip(base.extra, 0)}));
no('wrong root', auth, () => readVault({...base, root: flip(base.root, 0)}));

// History, rollback, forks and new devices.
const tipOf = x => cat(u64(43), digest(x));
const offer = o => follow({...base, newRoot: un(o.root), tip: tipOf(un(o.box)), store: {...file.store, [digest(un(o.box)).toString('hex')]: o.box}});
ok('register value', () => un(file.register).length === 64 && un(file.register).readBigUInt64BE(0) === 57n);
for (const o of file.nextAccepted) ok('next entry: ' + o.name, () => offer(o).number === 43n);
const why = {'save by a removed device': 'live writer', 'save by an unknown device': 'live writer', 'head signed for another purpose': 'signature',
  'save that also adds a writer': 'not the result', 'save made for an older record': 'head names another', 'save with approvals for no plan': 'entry fields', 'storage change without relocation approval': 'missing approval relocation',
  'approval signed for another role': 'signature', 'approval by the wrong key': 'wrong key', 'fewer copies without consent': 'missing approval fewer-copies',
  'used approval offered again': 'plan names another record', 'storage change that also changes approvers': 'not the result',
  'removal approved only by the owner': 'missing approval membership', 'entry that skips its parent': 'fork',
  'move without the old operator': 'missing approval fence', 'enrollment the new device did not sign': 'missing approval joining',
  'enrollment of a removed device': 'sponsor', 'loss approved only by the owner': 'missing approval loss', 'loss that names nothing': 'loss list',
  'rotation approved only by the same device': 'wrong key for cosigner', 'rotation that keeps the old recovery key': 'fresh root',
  'rotation without a handover for a kept device': 'handovers', 'handover to a device that was not kept': 'handovers',
  'rotation that brings back a removed device': 'kept device', 'rotation that leaves out the rotating device': 'kept device',
  'rotation that keeps more devices than approved': 'handovers', 'handover in an ordinary save': 'handovers',
  'entry whose two slots hold different keys': 'entry key check', 'entry with a false key check': 'entry key check',
  'approval key replaced by the owner key and a device': 'missing approval recovery', 'lost key approves its own replacement': 'lost key signed',
  "approval key replaced with help from the register's operator": 'wrong key for other-approver',
  'owner key replaced without the recovery key': 'missing approval recovery', 'owner key replaced with only the recovery key': 'missing approval other-approver',
  'approval key replaced without a device': 'missing approval writer', 'approval key replaced from a removed device': 'approver change',
  'new approval key that nobody holds': 'missing approval new-approver', 'new approval key that already has a role': 'fresh approver',
  'recovery key becomes an approval key': 'fresh approver', 'replacement of a key that has no role': 'approver change',
  'replacement that also takes the owner role': 'not the result',
  'role change without a writer': 'missing approval writer', 'role change from a removed writer': 'role change writer',
  'role change without the owner': 'missing approval owner', 'role change without a second authority': 'missing approval recovery',
  'operator vouches for role change': 'wrong key for other-approver', 'incoming membership key vouches for itself': 'wrong key for other-approver',
  'current membership key approves its own gain': 'recipient authorized own grant', 'role change missing acceptance': 'missing role acceptance',
  'unrelated key accepts a role': 'unexpected role acceptance', 'role change removes the owner': 'approver roles',
  'role change transfers ownership': 'owner must stay', 'role change duplicates a role': 'approver roles',
  'role change adds an unknown role': 'approver roles', 'role change grants to recovery key': 'ineligible role key',
  'role change without a change': 'same roles', 'role change skips retirement': 'not the result',
  'role change also changes the root commitment': 'not the result',
  'reconcile when nothing is frozen': 'not frozen', 'recovery replaced without the current recovery key': 'missing approval recovery',
  'recovery turned off by the owner key alone': 'missing approval recovery', 'recovery key used before': 'fresh credential',
  "save by a removed device in another device's name": 'signer keys', 'removal that also moves the register': 'register change', 'removal that also changes storage': 'storage change',
  "removal with an approval that isn't needed": 'extra approval', 'removal with its approvals in the wrong order': 'approval order',
  'removal approved for an older state of the vault': 'plan names another record', 'one role approved by two keys': 'approval membership',
  'removal whose plan names another cover sheet': 'plan names another cover', "removal of a device that isn't there": 'target', 'move to the same register': 'same register',
  'storage change that changes nothing': 'same storage', 'storage change that also saves': 'action', 'unknown action': 'action', 'loss accepted by a removed device': 'writer',
  'recovery to a removed device': 'recovering device', 'recovery to a device that already saves': 'recovering device'};
need(file.nextRefused.length === Object.keys(why).length, 'entry refusal list');
no('new root alone cannot read older history', auth, () => {
  const o = file.nextAccepted.find(x => x.root !== file.root);
  follow({...base, root: un(o.root), tip: tipOf(un(o.box)), store: {...file.store, [digest(un(o.box)).toString('hex')]: o.box}});
});
for (const o of file.nextRefused) no('next entry: ' + o.name, why[o.name], () => offer(o));
// Several entries in a row. Only the last one may be refused.
function runChain(c) {
  const v = un(c.vault);
  let at = c.creates ? undefined : {number: 42n, digest: readTip(base.tip).digest, raw: follow(base).raw};
  for (const [i, s] of c.steps.entries()) {
    const x = un(s.box), number = at ? at.number + 1n : 1n, e = openSlotOf(0, un(s.root), v, number, x);
    try { at ? checkEntry(at, number, e) : checkFirst(un(s.root), v, e); } catch (err) {
      if (i < c.steps.length - 1) throw new Error(`setup step ${i + 1} failed`);
      throw err;
    }
    at = {number, digest: digest(x), raw: e.entry.get(1)};
  }
  return recordOf(at.raw);
}
const chainWhy = {'vault created with a blocked device': 'first values', 'vault created with a retired key': 'first values', 'vault created frozen': 'first values',
  'old membership key still approves after split': 'wrong key for membership', 'role change through a frozen vault': 'frozen',
  'role change restores a retired key': 'ineligible role key', 'role change grants a trustee approval power': 'ineligible role key',
  'role change disables independent recovery': 'independent recovery role', 'role change removes every second authority': 'no second approver',
  'stale role change after another plan': 'plan names another record',
  'vault created at a later epoch': 'first values', 'vault created by another device than its writer': 'first head', 'one key counted as recovery key and approval key': 'one key in both roles',
  'save while frozen': 'live writer', 'reconcile without a resolution': 'missing approval resolution',
  'recover while frozen without a fence': 'missing approval fence', 'vault created with two writers': 'first writer',
  'vault created for another root': 'root commitment', 'recover a vault that has no recovery': 'recovery profile',
  'add recovery with a device and the owner key': 'missing approval independent', 'add recovery with one key in both roles': 'one key in both roles',
  'add recovery with one device signing twice': 'wrong key for cosigner', 'add recovery without a device': 'missing approval writer',
  'add recovery from a removed device': 'recovery change', 'add a recovery key nobody holds': 'missing approval new-recovery',
  'add recovery while frozen': 'frozen', 'replaced key still tries to approve': 'wrong key for membership',
  'replaced key comes back in another replacement': 'fresh approver', 'replaced key comes back through recovery': 'retired approver',
  'approval key replaced while frozen': 'frozen',
  'freeze a vault that nobody could unfreeze': 'nobody could unfreeze', 'recovery that leaves no owner key': 'approver roles', 'recovery with one role listed twice': 'approver roles',
  'recovery that makes a trusted person an approver': 'as an approver', "trusted person's key takes over an approval key": 'as an approver',
  'lost approval key named as a trusted person': 'retired key', 'trusted person listed with another key': 'wrong key for new-trustee',
  'recover with one trusted person': 'number of trustee', 'recover with a stranger as the second person': 'wrong key for trustee',
  'recover with the recovery key that was replaced': 'number of trustee', 'trusted person becomes the new device': 'as a device', 'trusted person joins as a device': 'as a device',
  'trusted people named without the current recovery key': 'missing approval recovery', 'trusted people named before all three accept': 'number of new-trustee',
  'trusted people named with one enough': 'trustee preset', 'only two trusted people named': 'trustee preset', 'one trusted person named twice': 'not sorted',
  'business enrollment missing the fifth approval': 'number of new-trustee', 'business enrollment with threshold two': 'trustee preset',
  'business recovery with two approvals': 'number of trustee', 'business recovery with a stranger': 'wrong key for trustee',
  'switch to family with two business approvals': 'number of trustee',
  'own device named as a trusted person': 'as a device', 'owner key named as a trusted person': 'one key in both roles', 'vault created with trusted people': 'first recovery'};
need(file.chainsRefused.length === Object.keys(chainWhy).length, 'chain refusal list');
for (const c of file.chainsAccepted) ok('chain: ' + c.name, () => runChain(c).get(8)[0] === BigInt(c.profile));
for (const c of file.chainsRefused) no('chain: ' + c.name, chainWhy[c.name], () => runChain(c));
// Devices that were away while the root changed twice.
const A = file.away, awayStore = Object.fromEntries(A.steps.map(s => [digest(un(s.box)).toString('hex'), s.box]));
const who = x => ({id: un(x.id), seed: un(x.seed)}), known = {tip: base.tip, record: follow(base).raw}, lastRoot = un(A.steps[3].root);
const tipAt = i => cat(u64(43 + i), digest(un(A.steps[i].box)));
const catchUp = (d, i = 3, more = {}) => follow({root: base.root, device: who(d), vault: base.vault, accepted: known, tip: tipAt(i), store: awayStore, ...more});
ok('kept device takes the new root', () => same(catchUp(A.desktop, 1).root, un(A.steps[1].root)));
ok('device that made the change continues with its new root', () => same(catchUp(A.phone, 1, {newRoot: un(A.steps[1].root)}).root, un(A.steps[1].root)));
ok('device away for two root changes catches up', () => { const v = catchUp(A.desktop); return v.number === 46n && same(v.root, lastRoot); });
// A device that has only the root, as after typing in a recovery kit.
const restart = (i, tip = 3, store = awayStore) => follow({root: i < 0 ? base.root : un(A.steps[i].root), vault: base.vault, tip: tipAt(tip), store});
ok('device without a history starts where its root was made', () => { const v = restart(3); return v.number === 46n && same(v.raw, catchUp(A.desktop).raw); });
ok('device without a history starts later when old entries are gone', () => follow({...base, accepted: undefined}).number === 42n);
no('root from before a change, without a history', 'this device was removed', () => restart(1));
no('wrong root without a history', 'no entry to start at', () => follow({...base, accepted: undefined, root: zero(32)}));
for (const [i, o] of file.startRefused.entries()) no('start: ' + o.name, i === 3 ? 'root commitment' : 'starting entry', () => follow({root: un(o.root), vault: base.vault,
  tip: tipOf(un(o.box)), store: {...file.store, [digest(un(o.box)).toString('hex')]: o.box}}));
// Real saves by a live device, with one fault in the contents.
const openWith = (c, more) => readVault({...base, tip: un(c.tip), store: {...file.store, ...Object.fromEntries(c.boxes.map(x => [digest(un(x)).toString('hex'), x])), ...more}});
for (const c of file.duplicateNames) {
  const {items} = openWith(c), matches = items.named(c.name);
  ok('rename preserves duplicate names and IDs: ' + c.name, () => {
    need(items.size === 7 && [...items].length === 7 && matches.length === 2 && !items.has('Example bank'), 'lost a name');
    need(new Set(matches.map(x => x.locker)).size === (c.name === 'Orders database' ? 1 : 2), 'locker identity');
    const old = readVault(base).items;
    for (const name of ['Example bank', c.name]) {
      const item = old.get(name), row = items.byId(item.get(1).toString('hex'));
      need(matches.includes(row) && same(encode(row.item), encode(item)), 'lost or changed item');
    }
  });
  no('never guess between two items named ' + c.name, 'ambiguous item name', () => items.get(c.name));
}
ok('editing one secret preserves the other six entries, including passkeys and files', () => {
  const before = readVault(base), after = openWith(file.mixedSave);
  const old = before.items.get('Orders database'), item = after.items.get('Orders database');
  const target = old.get(1).toString('hex');
  need(same(old.get(1), item.get(1)) && item.get(3) === old.get(3) + 1n, 'secret revision');
  need(value(item, 'Current') === 'synthetic-db-3' && value(item, 'Previous') === value(old, 'Previous'), 'secret edit');
  need(after.entries.size === 7 && before.entries.size === 7, 'inventory');
  for (const [id, entry] of before.entries) {
    const next = after.entries.get(id);
    if (id === target) need(next.get(5)[1] === entry.get(5)[1] + 1n && !same(next.get(5)[0], entry.get(5)[0]), 'secret link');
    else need(same(encode(entry), encode(next)), 'unrelated entry changed');
  }
});
// The second vault also changes the control box, which comes first.
const swapWith = i => i + 1;
const contentWhy = {'place with an unknown role': 'place: bad field 2', 'place with an unknown type': 'place: bad field 3', 'place without an address': 'place: bad field 4', 'one place listed twice': 'places not sorted',
  'cover sheet with another number': 'cover sequence', 'item without a date': 'missing field', 'passkey listed for another website': 'passkey destination',
  'cover sheet that follows another one': 'previous cover', "device listed with someone else's keys": 'device ID', 'writer missing from the device list': 'writer is not in',
  'devices in the wrong order': 'devices not sorted', 'application allowed to share items': 'standing permission', 'application allowed to use a passkey': 'may not use a passkey',
  'folders in a circle': 'folder tree', "folder in a folder that isn't there": 'folder tree', 'book of another locker': 'book locker',
  'item shown for another website than its own': 'item differs', 'item shown as another kind': 'item differs', 'item that holds another ID': 'item ID', 'one item listed twice': 'entries not sorted',
  'login with a passkey beside its password': 'item contents', 'item without its contents': 'item contents', 'item with an unknown field': 'unknown key', 'item whose website is not text': 'bad field 4',
  'login value with an unknown type': 'bad field 5', 'login value without its label': 'bad field 5', 'application in an unknown phase': 'application: bad field 4',
  'one-time code with an unknown algorithm': 'one-time code', 'one-time code with 9 digits': 'one-time code', 'one-time code with no period': 'one-time code', 'one-time code with a short key': 'one-time code',
  'retired items in the wrong order': 'control lists', 'retired item with a short ID': 'control lists', 'log page with a number that was used': 'log identity', 'log page of another device': 'log identity', 'log that hides an opening': 'log count', 'file with a path in its name': 'file name', 'file with too few pieces': 'piece count'};
// Storage that answers with another genuine box: same key, kind and number.
const other = [file.contentsAccepted[0], file.contentsAccepted.at(-1)], spot = i => digest(un(other[0].boxes[i])).toString('hex');
other[0].boxes.forEach((_, i) => no(`swapped box ${i}`, i === 3 ? 'missing entry' : 'digest', () => openWith({tip: other[0].tip, boxes: []}, {...Object.fromEntries(other[0].boxes.map(x => [digest(un(x)).toString('hex'), x])),
  [spot(i)]: other[1].boxes[swapWith(i)]})));
// The examples in RFC 6238, appendix B, with the keys from its errata.
const codeKey = n => Buffer.from('1234567890'.repeat(7).slice(0, n)), codeCBOR = (alg, key) => cat([0x84, alg, 8, 0x18, 30], key.length < 24 ? [0x40 | key.length] : [0x58, key.length], key);
for (const [seconds, ...want] of [[59, '94287082', '46119246', '90693936'], [1111111109, '07081804', '68084774', '25091201'], [20000000000, '65353130', '77737706', '47863826']])
  ok(`one-time codes at ${seconds}`, () => want.every((w, i) => codeAt(codeCBOR(i + 1, codeKey([20, 32, 64][i])), seconds) === w));
ok('vault with applications', () => { const v = readVault({...base, tip: un(file.hosts.vault.tip), store: {...file.store, ...Object.fromEntries(file.hosts.vault.boxes.map(x => [digest(un(x)).toString('hex'), x]))}}); return v.control.get(4).length === 6 && v.control.get(5).length === 3; });
need(file.contentsRefused.length === Object.keys(contentWhy).length, 'contents list');
for (const c of file.contentsAccepted) ok('contents: ' + c.name, () => openWith(c).items.size === 7);
// The list of places, compared with the one that this device saw before.
const placesNow = c => { const v = openWith(c); checkPlaces(readVault(base).control, v.control, v.record); return true; };
for (const c of file.contentsAccepted) ok('places after: ' + c.name, () => placesNow(c));
ok('places name the register and every store in use', () => { const v = readVault(base), xs = placesOf(v.control); return [v.record.get(5), ...v.record.get(14)[1]].every((id, i) => xs.some(x => same(x.get(1), id) && x.get(2) === (i ? 2n : 1n))); });
ok('a store that is no longer in use may go', () => { const v = openWith(file.placesRefused[3]), r = new Map(v.record); r.set(14, [1n, r.get(14)[1].filter(x => !same(x, un(file.providers.first)))]); checkPlaces(readVault(base).control, v.control, r); return true; });
const placeWhy = ['has moved', 'has moved', 'has moved', 'in use was dropped', 'in use was dropped'];
file.placesRefused.forEach((c, i) => { ok('looks right alone: ' + c.name, () => openWith(c)); no('places: ' + c.name, placeWhy[i], () => placesNow(c)); });
for (const c of file.contentsRefused) no('contents: ' + c.name, contentWhy[c.name], () => openWith(c));
no('stolen device left off the list', 'this device was removed', () => catchUp(A.stolen));
no('stolen device with the old root opens a later entry', auth, () => openSlotOf(1, base.root, base.vault, 46n, un(A.steps[3].box)));
const handed = openSlotOf(1, base.root, base.vault, 44n, un(A.steps[1].box)).entry;
const takeHandover = (seed, old) => {
  const [id, kem, sealed] = handed.get(2)[0], c = recordOf(handed.get(1)).get(9);
  return unseal(cat(decapsulate(seed, kem), old), 'handover', kem, cat(base.vault, id, c, u64(44)), sealed);
};
ok('handover opens with the right device and old root', () => same(takeHandover(un(A.desktop.seed), base.root), un(A.steps[1].root)));
no('stolen device opens a handover meant for another', auth, () => takeHandover(un(A.stolen.seed), base.root));
no('handover opened with only the X25519 key', auth, () => takeHandover(flip(un(A.desktop.seed), 5), base.root));
no('handover opened with only the ML-KEM key', auth, () => takeHandover(flip(un(A.desktop.seed), 70), base.root));
no('handover without the old root', auth, () => takeHandover(un(A.desktop.seed), zero(32)));
no('handover that holds another root', 'root commitment', () => follow({root: base.root, device: who(A.desktop), vault: base.vault, accepted: known,
  tip: tipOf(un(A.wrongRoot)), store: {[digest(un(A.wrongRoot)).toString('hex')]: A.wrongRoot}}));
no('entry with an altered previous digest', auth, () => openSlotOf(0, lastRoot, base.vault, 46n, flip(un(A.steps[3].box), 8)));
ok('history already accepted', () => follow({...base, accepted: {tip: base.tip, record: follow(base).raw}}).number === 42n);
no('old entry offered again', 'rollback', () => follow({...base, accepted: {tip: base.tip, record: follow(base).raw}, tip: base.accepted.tip}));
const split = un(file.fork.box), forked = {...base, tip: un(file.fork.tip), store: {...file.store, [digest(split).toString('hex')]: file.fork.box}};
ok('each side of a split looks valid alone', () => follow(forked).number === 42n);
no('split seen by a device that has the other side', 'fork', () => follow({...forked, accepted: {tip: base.tip, record: follow(base).raw}}));
no('tip that leads nowhere', 'missing entry', () => follow({...base, tip: cat(u64(43), Buffer.alloc(48, 7))}));
ok('mirror that lags', () => freshTip(base.tip, [base.accepted.tip, base.tip]));
no('old register with one honest mirror', 'mirror disagrees', () => freshTip(base.accepted.tip, [base.accepted.tip, base.tip]));
no('split seen by a mirror', 'mirror disagrees', () => freshTip(un(file.fork.tip), [base.tip]));

// Witness certificates.
const W = file.witness, gid = un(W.group);
ok('three of four witnesses', () => same(certified(un(W.certificate), gid).tip, base.tip));
no('two of four witnesses', 'too few', () => certified(un(W.tooFew), gid));
no('one witness counted twice', 'twice', () => certified(un(W.repeated), gid));
no('a signer outside the group', 'not a witness', () => certified(un(W.stranger), gid));
no('another witness group', 'witness group', () => certified(un(W.certificate), zero(32)));
ok('location card', () => {
  const c = shape(parse(un(file.locationCard)), {1: req(bytes(32)), 2: req(list), 3: req(list), 4: req(list)}, 'card');
  const place = x => list(x) && x.length === 3 && bytes(32)(x[0]) && num(x[1]) && (x[1] >= 1n && x[1] <= 7n || x[1] >= 64n) && text(x[2]);
  return same(c.get(1), base.vault) && same(c.get(2)[0], un(file.registerID)) && [c.get(2), ...c.get(3), ...c.get(4)].every(place);
});

// One round of the activity mode: two members with two slots of 16,384 bytes.
const R = file.round, SIZE = 16384, roundHeader = cat('VLTP', [1, 0, 1, 0], un(R.group), u32(SIZE), u32(2), u32(2), u64(9));
const openSlot = (key, x) => {
  const p = unseal(key, 'slot', x.subarray(0, 32), roundHeader, x.subarray(32)), n = p.readUInt32BE(0);
  need(n <= p.length - 4 && p.subarray(4 + n).every(x => x === 0), 'slot padding');
  return p.subarray(4, 4 + n);
};
const cut = x => Array.from({length: x.length / SIZE}, (_, i) => x.subarray(i * SIZE, (i + 1) * SIZE));
function readRound(x) {
  need(x.length === 4 * SIZE + 4627, 'publication size');
  const slots = x.subarray(0, 4 * SIZE);
  verify(un(R.relayKey), 'round', cat(roundHeader, slots), x.subarray(4 * SIZE));
  return cut(slots).map(s => openSlot(un(R.channelKey), s)).filter(m => m.length);
}
ok('round carries one delivery among filler', () => {
  const found = readRound(un(R.publication));
  return found.length === 1 && same(found[0], un(file.delivery.message));
});
ok('contribution holds the same slots', () => {
  const x = un(R.contribution), mine = unseal(un(R.memberKey), 'ingress', x.subarray(0, 32), roundHeader, x.subarray(32));
  const all = cut(un(R.publication).subarray(0, 4 * SIZE));
  return x.length === 2 * SIZE + 48 && cut(mine).every(s => all.some(y => same(s, y)));
});
no('altered round', 'signature', () => readRound(flip(un(R.publication), 5)));
no('relay without the channel key', auth, () => openSlot(un(R.memberKey), cut(un(R.publication).subarray(0, 4 * SIZE))[0]));

const names = Object.keys(file.store), opened = readVault(base), coverName = opened.record.get(4).toString('hex');
const firstName = readTip(base.accepted.tip).digest.toString('hex');
const papers = opened.items.get('House papers').get(9), wanted = new Set(papers.flatMap(f => f[4].map(d => d.toString('hex'))));
ok('opening the vault fetches no file', () => readVault({...base, store: Object.fromEntries(Object.entries(file.store).filter(([n]) => !wanted.has(n)))}).items.size === 7);
for (const f of papers) ok('file: ' + f[1], () => same(digest(readFile(f, base.vault, file.store)), un(file.files.digests[f[1]])));
for (const f of papers) for (const d of f[4]) {
  const n = d.toString('hex');
  no('missing piece', 'missing box', () => readFile(f, base.vault, {...file.store, [n]: undefined}));
  no('altered piece', 'digest', () => readFile(f, base.vault, {...file.store, [n]: flip(un(file.store[n]), 100).toString('base64')}));
}
no('file opened for another vault', auth, () => readFile(papers[0], zero(32), file.store));
ok('piece counts', () => parse(un(file.files.counts)).every(([size, n]) => BigInt(pieceCount(Number(size))) === n));
const fileWhy = {'file with a path in its name': 'file name', 'file name that reverses its ending': 'file name', 'file over the limit': 'file size', 'file with a missing piece': 'piece count',
  'file with an extra piece': 'piece count', 'file with its pieces swapped': auth, 'file with one piece used twice': auth, 'file longer than its pieces': 'piece length',
  'file shorter than its pieces': 'piece length', 'file under another ID': auth, 'file with the wrong key': auth, 'empty file list': 'bad field 9'};
need(file.files.refuse.length === Object.keys(fileWhy).length, 'file refusal list');
for (const x of file.files.refuse) no(x.name, fileWhy[x.name], () => readFile(itemBody(parse(un(x.item))).get(9)[0], base.vault, file.store));
for (const n of names) {
  if (n === firstName || wanted.has(n)) continue; // already accepted, or a piece checked above
  const isEntry = un(file.store[n])[5] === KIND.entry;
  no('missing box', isEntry ? 'missing entry' : 'missing box', () => readVault({...base, store: {...file.store, [n]: undefined}}));
  no('altered box', isEntry ? 'missing entry' : 'digest', () => readVault({...base, store: {...file.store, [n]: flip(un(file.store[n]), 100).toString('base64')}}));
}
const coverBox = un(file.store[coverName]), ck = un(E.coverKey), vault = un(file.vault);
const openCover = (x, version = 7) => openBox(KIND.cover, ck, vault, zero(32), version, x);
for (const [i, why] of [[0, 'header'], [4, 'header'], [5, 'header'], [6, 'header'], [7, 'header'], [8, auth], [40, auth], [-1, auth]])
  no(`cover byte ${i}`, why, () => openCover(flip(coverBox, i)));
no('cover at another version', auth, () => openCover(coverBox, 8));
no('cover from another vault', auth, () => openBox(KIND.cover, ck, flip(vault, 0), zero(32), 7, coverBox));
no('cover cut short', 'size', () => openCover(coverBox.subarray(0, -1)));
const reasons = {'padding is not zero': 'padding', 'length exceeds the box': 'length exceeds', 'bytes after the body': 'trailing',
  'number not in shortest form': 'shortest', 'duplicate key': 'map key order', 'unknown key below 64': 'unknown key', 'sequence differs from the link': 'cover sequence',
  null: 'CBOR type', 'negative number': 'CBOR type', 'floating-point number': 'CBOR type', tag: 'CBOR type', 'bytes without a length': 'CBOR type', 'contents nested too deep': 'too deep',
  'text not in NFC form': 'text form', "text that isn't UTF-8": 'encod', 'array that ends early': 'ends early'};
need(file.refuse.length === Object.keys(reasons).length, 'refusal list');
for (const r of file.refuse) no(r.name, reasons[r.name], () => {
  const c = shape(openCover(un(r.box)), {1: req(num), 2: opt(bytes(48)), 3: req(list), 4: req(link), 5: req(link), 6: req(list), 7: req(num)}, 'cover');
  need(c.get(1) === 7n, 'cover sequence');
});

const u = {box: un(file.unlock.box), secret: un(file.unlock.deviceSecret), password: file.unlock.password};
ok('password and device open the root', () => same(unlock(u.box, u.password, u.secret), base.root));
ok('password typed in another Unicode form', () => same(unlock(u.box, u.password.normalize('NFD'), u.secret), base.root));
no('wrong password', auth, () => unlock(u.box, u.password + ' ', u.secret));
no('wrong device', auth, () => unlock(u.box, u.password, flip(u.secret, 0)));
no('weaker Argon2 settings', 'Argon2', () => { const x = Buffer.from(u.box); x.writeUInt32BE(1024, 136); return unlock(x, u.password, u.secret); });
for (const x of file.unlockRefused) no('unlock: ' + x.name, x.name.startsWith('too') ? 'Argon2' : 'unlock method', () => unlock(un(x.box), x.password, u.secret));
no('unlock box moved to another device', auth, () => unlock(flip(u.box, 40), u.password, u.secret));
ok('security key opens the extra secret', () => same(unlock(un(file.extraUnlock.box), '', un(file.extraUnlock.deviceSecret)), base.extra));

const [k1, k2] = file.kit;
ok('both kit halves give the root', () => same(joinKit(1, k1, k2), base.root) && same(joinKit(1, k2, k1), base.root));
ok('kit typed by hand', () => same(joinKit(1, k1.toLowerCase().replace(/-/g, ' ').replace(/0/g, 'o').replace(/1/g, 'l'), k2), base.root));
for (const x of file.kitRefused) no('kit: ' + x.name, 'kit header', () => joinKit(1, ...x.halves));
no('kit with a changed spare bit', 'kit padding', () => joinKit(1, k1.replace(/.$/, c => '0123456789ABCDEFGHJKMNPQRSTVWXYZ'['0123456789ABCDEFGHJKMNPQRSTVWXYZ'.indexOf(c) ^ 1]), k2));
no('same half twice', 'do not match', () => joinKit(1, k1, k1));
no('kit typing mistake', 'kit check', () => joinKit(1, (k1[12] === '7' ? (s => s.slice(0, 13) + (s[13] === '8' ? '9' : '8') + s.slice(14)) : (s => s.slice(0, 12) + '7' + s.slice(13)))(k1), k2));
const [l1, l2] = file.lockKit;
ok('lock kit gives the extra secret and finds its locker', () => same(joinKit(2, l1, l2), base.extra) && lockerFor(joinKit(2, l1, l2), base.vault, opened.cover) === 'Sensitive');
ok('both kits open everything after every device is lost', () => {
  const v = readVault({...base, root: joinKit(1, k1, k2), extra: joinKit(2, l1, l2)});
  return v.items.size === 7 && v.closed.length === 0;
});
ok('root kit alone leaves the extra lock closed', () => readVault({...base, root: joinKit(1, k1, k2), extra: undefined}).closed.join() === 'Sensitive');
no('lock kit without the root', auth, () => readVault({...base, root: joinKit(2, l1, l2)}));
no('halves of two different kits', 'do not match', () => joinKit(1, k1, l2));
no('root half with a lock half that has the same ID', 'do not match', () => joinKit(1, k1, file.mixedHalf));
no('lock kit used as a root kit', 'another kind', () => joinKit(1, l1, l2));
no('root kit used as a lock kit', 'another kind', () => joinKit(2, k1, k2));
no('lock kit for a lock that was replaced', 'opens no locker', () => lockerFor(joinKit(2, ...file.oldLockKit), base.vault, opened.cover));

// Passkeys: what the key holder signs, for whom, and what it refuses.
const P = file.passkeys, vaultItems = opened.items, bank = itemBody(parse(un(P.original)));
const asked = s => ({site: s.site, origin: s.origin, challenge: un(s.challenge), approved: true, verified: s.verified, saved: s.saved});
const kinds = new Set();
for (const s of P.signIns) {
  const p = vaultItems.get(s.item).get(8), q = asked(s);
  ok('sign-in: ' + s.item, () => {
    const x = signInMessage(p, q);
    kinds.add(verifySignIn(p, x.message, un(s.signature)));
    return same(x.client, un(s.clientData)) && same(x.data, un(s.authenticatorData));
  });
  no('sign-in replayed for another challenge', 'signature', () => verifySignIn(p, signInMessage(p, {...q, challenge: flip(q.challenge, 0)}).message, un(s.signature)));
  no('sign-in that claims another check of the person', 'signature', () => verifySignIn(p, signInMessage(p, {...q, verified: !q.verified}).message, un(s.signature)));
  if (s.prfInput) ok('PRF output: ' + s.item, () => same(prf(p, s.verified, un(s.prfInput)), un(s.prfOutput)));
}
ok('three kinds of passkey', () => [...kinds].join() === 'ES256,Ed25519,ML-DSA-65');
const bankKey = bank.get(8), visit = {...asked(P.signIns[0])};
for (const origin of ['https://login.bank.example', 'https://bank.example:8443']) ok('passkey used at ' + origin, () => signInMessage(bankKey, {...visit, origin}).data.length === 37);
for (const [origin, reason] of [['http://bank.example', 'https'], ['https://evil-bank.example', 'another site'], ['https://bank.example.evil.test', 'another site'],
  ['https://example', 'another site'], ['https://xn--bnk-8ka.example', 'another site']]) no('passkey used at ' + origin, reason, () => signInMessage(bankKey, {...visit, origin}));
no('page asks for the passkey of another site', 'another site', () => signInMessage(bankKey, {...visit, site: 'evil.example', origin: 'https://evil.example'}));
no('passkey used without the person', 'nobody approved', () => signInMessage(bankKey, {...visit, approved: false}));
no('application given a passkey', 'application may not', () => noPasskey(parse(un(P.permission))[2], vaultItems));
const passkeyWhy = {'passkey with a password beside it': 'item contents', 'passkey listed for another site': 'passkey destination', 'passkey listed for two sites': 'passkey destination',
  'passkey site with a scheme': 'passkey site', 'passkey site in capitals': 'passkey site', 'passkey site not in ASCII form': 'passkey site', 'passkey with a short credential ID': 'bad field 1',
  'passkey with a long user handle': 'bad field 3', 'passkey without a user handle': 'passkey', 'passkey with one PRF seed': 'bad field 7', 'passkey with a key type not listed': 'passkey type',
  'passkey with bytes after its key': 'private key encoding', 'passkey stored as a login': 'item contents',
  'passkey with empty small data': 'bad field 8', 'passkey with too much small data': 'bad field 8', 'passkey with too much large data': 'bad field 9', 'passkey with a payment mark that is false': 'bad field 10'};
need(P.refuse.length === Object.keys(passkeyWhy).length, 'passkey refusal list');
for (const x of P.refuse) no(x.name, passkeyWhy[x.name], () => itemBody(parse(un(x.item))));
for (const x of P.edits) (['new names', 'new large data'].includes(x.name) ? (n, f) => ok(n, f) : (n, f) => no(n, 'passkey changed', f))('passkey edit: ' + x.name, () => { passkeyEdit(bank, itemBody(parse(un(x.item)))); });

// Website data, new passkeys and payments.
const full = itemBody(parse(un(P.full))), fullKey = full.get(8);
ok('passkey with website data', () => fullKey.get(8).toString() === 'synthetic small data' && fullKey.get(9).length === 22000 && fullKey.get(10));
for (const x of P.fullEdits) (x.name.includes('large data') ? (n, f) => ok(n, f) : (n, f) => no(n, 'passkey changed', f))('full passkey edit: ' + x.name, () => { passkeyEdit(full, itemBody(parse(un(x.item)))); });
P.signInsWithData.forEach((s, i) => {
  const p = i ? bankKey : fullKey, x = signInMessage(p, {...asked(s), small: true});
  ok(`sign-in with small data ${i}`, () => { verifySignIn(p, x.message, un(s.signature)); return same(x.data, un(s.authenticatorData)) && x.data[32] & 128; });
  no(`small data left out of the signature ${i}`, 'signature', () => verifySignIn(p, signInMessage(p, asked(s)).message, un(s.signature)));
  no(`small data of another passkey ${i}`, 'signature', () => verifySignIn(p, signInMessage(i ? fullKey : bankKey, {...asked(s), small: true}).message, un(s.signature)));
});
P.registrations.forEach((s, i) => {
  const p = vaultItems.get(s.item).get(8), x = newPasskeyMessage(p, {...asked(s), stored: [true, undefined, false][i]});
  ok('new passkey: ' + s.item, () => same(x.client, un(s.clientData)) && same(x.attestation, un(s.attestation)) && same(p.get(1), un(s.credential)));
  no('new passkey for another site: ' + s.item, 'another site', () => newPasskeyMessage(p, {...asked(s), origin: 'https://evil.example'}));
  no('new passkey over http: ' + s.item, 'https', () => newPasskeyMessage(p, {...asked(s), origin: s.origin.replace('https', 'http')}));
  no('new passkey that nobody approved: ' + s.item, 'nobody approved', () => newPasskeyMessage(p, {...asked(s), approved: false}));
});
const paid = s => ({site: s.site, origin: s.origin, challenge: un(s.challenge), payeeName: s.payeeName || undefined, payeeOrigin: s.payeeOrigin || undefined, currency: s.currency, value: s.value, account: s.account, details: s.details || undefined, approved: true, verified: true});
P.payments.forEach((s, i) => {
  ok(`payment ${i}`, () => { const x = paymentMessage(fullKey, paid(s)); verifySignIn(fullKey, x.message, un(s.signature)); const c = JSON.parse(x.client); return same(x.client, un(s.clientData)) && same(x.data, un(s.authenticatorData)) && c.type === 'payment.get' && c.payment.total.value === s.value; });
  for (const [what, more] of [['amount', {value: '2500.00'}], ['currency', {currency: 'USD'}], ['payee', {payeeName: 'Someone else'}], ['shop', {origin: 'https://evil.example'}], ['account', {account: 'Another account'}], ['challenge', {challenge: Buffer.alloc(32)}]])
    no(`payment ${i} with another ${what}`, 'signature', () => verifySignIn(fullKey, paymentMessage(fullKey, {...paid(s), ...more}).message, un(s.signature)));
});
const pay = paid(P.payments[0]), badPay = (name, why, more, p = fullKey) => no('payment ' + name, why, () => paymentMessage(p, {...pay, ...more}));
badPay('with a passkey that may not', 'may not confirm', {}, bankKey); badPay('of another bank', 'another site', {site: 'evil.example'}); badPay('that nobody approved', 'nobody approved', {approved: false});
badPay('without checking the person', 'nobody approved', {verified: false}); badPay('without a payee', 'payee', {payeeName: undefined, payeeOrigin: undefined}); badPay('to a page without https', 'payee', {payeeOrigin: 'http://shop.example'});
badPay('with text that changes direction', 'payee', {payeeName: 'Shop\u202e'}); badPay('from a page without https', 'https', {origin: 'http://shop.example'}); badPay('without an account', 'account', {account: ''});
for (const value of ['-5', '1,000', '1e3', '.5', '5.', '', ' 5']) badPay('of ' + JSON.stringify(value), 'amount', {value});
badPay('in a made-up currency', 'amount', {currency: 'cad'});
no('payment used as a sign-in', 'signature', () => verifySignIn(fullKey, signInMessage(fullKey, {site: pay.site, origin: 'https://' + pay.site, challenge: pay.challenge, approved: true, verified: true, saved: true}).message, un(P.payments[0].signature)));

// Cards, addresses and documents.
for (const x of file.details.good) ok('details: ' + x.name, () => { itemBody(parse(un(x.item))); });
ok('details: card fields', () => { const v = itemBody(parse(un(file.details.good[0].item))), x = standardFields(v.get(2), v.get(5)); return x.size === 7 && x.get('number') === '4111111111111111'; });
const detailWhy = {'card number with spaces': 'value of', 'card with an unknown field': 'standard field', 'card with the same field twice': 'used twice', 'card that expires on a day': 'value of', 'card that expires in month 13': 'value of',
  'card with an empty field': 'value of', 'card with a hidden character': 'value of', 'card with an old field': 'not current', 'address with a country name': 'value of', 'address with a card number': 'standard field',
  "document with a date that doesn't exist": 'value of', 'document of an unknown type': 'value of', 'login with a standard field': 'standard field'};
need(file.details.refuse.length === Object.keys(detailWhy).length, 'details refusal list');
for (const x of file.details.refuse) no(x.name, detailWhy[x.name], () => itemBody(parse(un(x.item))));

const now = 29800000n * 60n;
ok('delivery opens for its recipient', () => value(receive(file.delivery, now), 'Password') === E.password);
no('expired delivery', 'expired', () => receive(file.delivery, now + 3600n));
no('delivery to someone who has only the X25519 key', auth, () => receive({...file.delivery, recipientSeed: flip(un(file.delivery.recipientSeed), 5).toString('base64')}, now));
no('delivery to someone who has only the ML-KEM key', auth, () => receive({...file.delivery, recipientSeed: flip(un(file.delivery.recipientSeed), 70).toString('base64')}, now));
no('delivery that forces a zero X25519 result', 'X25519 result is zero', () => receive(file.delivery, now, un(file.delivery.zeroX25519)));
no('delivery that leaves X25519 out', 'message sizes', () => receive(file.delivery, now, un(file.delivery.withoutX25519)));
no('delivery with another recipient', 'recipient', () => receive({...file.delivery, recipientKey: flip(un(file.delivery.recipientKey), 0).toString('base64')}, now));
no('delivery with another item in its place', 'item digest', () => receive(file.delivery, now, un(file.delivery.swappedItem)));
no('delivery with an altered item', 'item digest', () => receive(file.delivery, now, flip(un(file.delivery.message), -1)));
no('delivery from another sender', 'signature', () => receive({...file.delivery, senderKey: file.delivery.otherKey}, now));
const H = file.sharing;
// Read-only members.
for (const c of file.readers.accepted) ok('readers: ' + c.name, () => runChain(c).get(8)[0] === BigInt(c.profile));
const readerWhy = ['live writer', 'live writer', 'wrong key for writer', 'wrong key for cosigner', 'missing approval membership', 'missing approval joining', 'sponsor', 'sponsor', 'target', 'not the result', 'not the result', 'handovers', 'kept reader', 'rotating device', 'not the result', 'as a device'];
need(readerWhy.length === file.readers.refused.length, 'reader list');
file.readers.refused.forEach((c, i) => no('readers: ' + c.name, readerWhy[i], () => runChain(c)));
const readerView = (name, more) => { const c = file.readers.accepted.find(x => x.name === name), boxes = Object.fromEntries(c.steps.map(s => [digest(un(s.box)).toString('hex'), s.box]));
  return follow({...base, tip: cat(u64(42 + c.steps.length), digest(un(c.steps.at(-1).box))), store: {...file.store, ...boxes}, device: {id: un(file.readers.reader.id), seed: un(file.readers.reader.kemSeed)}, ...more}); };
ok('a reader gets the new root', () => same(readerView('change the root and keep a reader').root, un(file.readers.accepted[5].steps[1].root)));
no('a reader who was left out', 'this device was removed', () => readerView('change the root and leave a reader out'));

// Services.
const V = file.services, svc = openWith(V.vault), itemOf = n => svc.items.get({mail: 'Mail service', signing: 'Receipt signing', wrapping: 'Orders encryption'}[n]), con = connection(un(V.code)), hi = [V.kemSeed, V.hello, V.welcome].map(un);
ok('service suspended in the next save', () => openWith(V.suspended).control.get(3).find(x => same(x.get(3), un(V.measurement))).get(4) === 4n);
ok('measurement of a service', () => same(measurementOf(con.id, un(V.programDigest)), un(V.measurement)) && svc.control.get(3).some(x => same(x.get(3), un(V.measurement))));
no('measurement of another program', 'differs', () => need(same(measurementOf(con.id), un(V.measurement)), 'differs'));
const sk = serviceKeys(con, ...hi);
ok('service session', () => openFrame(con, sk.toHost, 7, 1, un(V.request)).op === 'status' && openFrame(con, sk.toService, 8, 1, un(V.answer)).ok === true);
no('session with the wrong code', auth, () => { const c = {id: con.id, key: flip(con.key, 0)}; openFrame(c, serviceKeys(c, ...hi).toHost, 7, 1, un(V.request)); });
no('session with an altered hello', auth, () => openFrame(con, serviceKeys(con, hi[0], flip(hi[1], 30), hi[2]).toHost, 7, 1, un(V.request)));
no('session opened later with only the connection key', auth, () => openFrame(con, serviceKeys(con, un(H.stranger.kemSeed), hi[1], hi[2]).toHost, 7, 1, un(V.request)));
no('request sent back as an answer', 'frame', () => openFrame(con, sk.toService, 8, 1, un(V.request)));
no('request with another count', 'frame', () => openFrame(con, sk.toHost, 7, 2, un(V.request)));
for (const k of ['wrapped', 'wrappedOld']) ok('data key: ' + k, () => same(unwrapDataKey(itemOf('wrapping'), un(V.context), un(V[k])), un(V.dataKey)));
no('data key with another context', auth, () => unwrapDataKey(itemOf('wrapping'), Buffer.from('orders/2025'), un(V.wrapped)));
no('data key for another item', 'wrapped key', () => unwrapDataKey(itemOf('wrapping'), un(V.context), un(V.wrappedOther)));
no('data key with an unknown key', 'unknown wrapping key', () => unwrapDataKey(itemOf('wrapping'), un(V.context), flip(un(V.wrapped), 45)));
no('altered data key', auth, () => unwrapDataKey(itemOf('wrapping'), un(V.context), flip(un(V.wrapped), -1)));
ok('digest of a request', () => svc.control.get(5).some(x => same(x.get(6), requestDigest('get', un(E.itemID)))));
const serviceWhy = ['private key encoding', 'wrapping key size', 'key in another kind', 'rotation: bad field 3', 'rotations not sorted', 'temporary login: bad field 4', 'temporary login: bad field 3', 'temporary logins not sorted', 'temporary login: bad field 6',
  'rule for requests: bad field 3', 'row of a rule', 'row of a rule', 'address', 'where the secret goes', 'further headers', 'time of an open request', 'open request', 'open request: bad field 3', 'open request', 'headers'];
need(serviceWhy.length === V.refused.length, 'service list');
V.refused.forEach((c, i) => no('services: ' + c.name, serviceWhy[i], () => openWith(c)));

// A change on a schedule, step by step.
const mail = itemOf('mail'), minuteNow = 29800000n, vals = xs => xs.map(([s, v]) => [s, 1n, 'Password', Buffer.from(v)]), user = mail.get(5)[0];
const withVals = (item, xs, rev = item.get(3) + 1n, more = []) => new Map([...item, [3, rev], [5, [user, ...vals(xs)]], ...more]);
const renew = (control, rev, edit = p => p) => new Map(control).set(4, control.get(4).map(p => same(p.get(3), mail.get(1)) ? edit(new Map(p).set(7, rev)) : p)).set(11, [new Map(control.get(11)[0]).set(4, minuteNow + 43200n)]);
const A1 = withVals(mail, [[1n, 'mail-3'], [2n, 'synthetic-mail-2'], [3n, 'synthetic-mail-1']]), C1 = renew(svc.control, 5n), A2 = withVals(A1, [[2n, 'mail-3'], [3n, 'synthetic-mail-2']]), C2 = renew(C1, 6n);
ok('first step of a change on a schedule', () => { checkRotation(mail, A1, svc.control, C1, minuteNow); });
ok('last step of a change on a schedule', () => { checkRotation(A1, A2, C1, C2, minuteNow); });
no('new password without saving it first', 'first step', () => checkRotation(mail, withVals(mail, [[2n, 'mail-3'], [3n, 'synthetic-mail-2']]), svc.control, C1, minuteNow));
no('second pending password', 'last step', () => checkRotation(A1, withVals(A1, [[1n, 'mail-4'], [2n, 'synthetic-mail-2']]), C1, C2, minuteNow));
no('change that forgets the old password', 'last step', () => checkRotation(A1, withVals(A1, [[2n, 'mail-3']]), C1, C2, minuteNow));
no('change that also moves the item', 'something else', () => checkRotation(mail, withVals(mail, [[1n, 'mail-3'], [2n, 'synthetic-mail-2'], [3n, 'synthetic-mail-1']], 5n, [[4, ['evil.example']]]), svc.control, C1, minuteNow));
for (const [name, edit] of [['another action', p => p.set(4, 5n)], ['a later expiry', p => p.set(5, p.get(5) + 1n)], ['a new permission', p => p.set(1, zero(32))]])
  no('renewal with ' + name, 'widened', () => checkRotation(mail, A1, svc.control, renew(svc.control, 5n, edit), minuteNow));
no('renewal of an expired permission', 'widened', () => checkRotation(mail, A1, svc.control, C1, minuteNow + 20000n));
no('change on a schedule for an item without one', 'no rotation', () => checkRotation(itemOf('signing'), itemOf('signing'), svc.control, C1, minuteNow));

// Temporary logins.
const logins = V.logins, dbID = un(V.items.database), due = (at, control = svc.control) => overdue([...Object.values(logins), 'postgres', 'v_orders', 'v_0000000000_00000000_zzzzzzzzzz'], base.vault, dbID, control, at);
ok('name of a temporary login', () => { const x = readLogin(logins.running); return logins.running.length === 32 && x.end === minuteNow + 60n && x.tag === loginTag(base.vault, dbID, un(V.app)) && loginName(x.tag, x.end, Buffer.from(logins.running.slice(-10), 'hex')) === logins.running; });
ok('logins that a host ends now', () => due(minuteNow).sort().join() === [logins.over, logins.closed, logins.oldElsewhere].sort().join());
ok('every login ends, and other users stay', () => due(minuteNow + 60n).length === 5);
ok('logins of a suspended service end at once', () => due(minuteNow, new Map([...svc.control, [3, openWith(V.suspended).control.get(3)]])).includes(logins.running));

// Web requests that the host makes.
const ruleOf = n => svc.control.get(13).find(r => same(r.get(1), un(V.items[n]))), named = n => [...svc.items.values()].find(i => same(i.get(1), un(V.items[n]))), payRule = ruleOf('payments'), payItem = named('payments');
for (const c of V.calls) ok('web request: ' + c.name, () => { let r; try { r = judge(payRule, payItem, c.method, c.url, c.headers, un(c.body)); } catch { r = 'invalid'; } return r === c.result; });
const goes = secretHeader(payRule, payItem);
ok('where the secret goes', () => goes.name === 'authorization' && goes.value === 'Bearer synthetic/pay+key-1' && secretHeader(ruleOf('customers'), named('customers')).value === 'Basic ' + Buffer.from('robot:synthetic-crm-1').toString('base64'));
V.echoes.forEach(([x, want], i) => ok('answer without the secret ' + (i + 1), () => clean(Buffer.from(x), goes).body.toString() === want));
for (const [name, v] of [['a short secret', 'short-1'], ['a secret with a line break', 'synthetic\r\nx: y']]) no(name, 'secret', () => secretHeader(payRule, new Map([...payItem, [5, [[2n, 5n, 'API key', Buffer.from(v)]]]])));

// Asking a person.
const yes_ = openWith(V.approved).control, asks = [V.asks.refund, V.asks.sign].map(un), scope = {revision: 4n, epoch: svc.record.get(6)}, agree = (next, ask = asks[0], at = minuteNow) => checkYes(svc.control, next, ask, at, scope);
const alteredYes = (k, v) => new Map(yes_).set(5, [...yes_.get(5).slice(0, -1), new Map(yes_.get(5).at(-1)).set(k, v)]);
ok('a yes becomes a one-use approval', () => { agree(yes_); const [a] = svc.control.get(14).filter(x => same(x.get(1), asks[0])); return same(askedDigest(a.get(3)), yes_.get(5).at(-1).get(6)); });
ok('digest of a message to sign', () => same(askedDigest(svc.control.get(14).find(x => same(x.get(1), asks[1])).get(3)), digest(Buffer.from('release 2.6'))));
for (const [name, k, v] of [['another request', 6, digest(Buffer.from('x'))], ['another item', 4, dbID], ['another application', 3, dbID], ['another action', 5, 3n], ['a nonce of its own', 2, dbID]]) no('yes for ' + name, 'another approval', () => agree(alteredYes(k, v)));
no('yes that lasts for more than an hour', 'end of the approval', () => agree(alteredYes(7, minuteNow + 61n)));
no('yes that also adds a permission', 'another approval', () => agree(new Map(yes_).set(4, [])));
no('yes that leaves the question open', 'another approval', () => agree(new Map(yes_).set(14, svc.control.get(14))));
no('yes to a question that nobody asked', 'no open request', () => agree(yes_, dbID));
no('yes after the time has passed', 'too late', () => agree(yes_, asks[0], minuteNow + 120n));

// Sharing with people: the list, cards and letters.
const whoIs = p => ({id: un(p.id), signingKey: un(p.signingKey), kemKey: un(p.kemKey), kemSeed: un(p.kemSeed)}), [me, friend] = [H.me, H.friend].map(whoIs);
const listOf = (state = 1n, received = []) => new Map([[2, [new Map([[1, me.id], [3, me.signingKey], [6, state]])]], [5, received]]);
const letter = (x, sharing = listOf(), who = friend, at = now) => readLetter(un(x), who, sharing, at), took = letter(H.item);
const gotBefore = (number, version = 2n, state = 1n) => new Map([[1, zero(32)], [2, me.id], [3, base.vault], [4, un(E.itemID)], [5, number], [6, state], [7, un(E.itemID)], [8, version]]);
ok('people, open cards, shares and shared vaults', () => { const v = openWith(H.vault), x = v.sharing; checkPlaces(readVault(base).control, v.control, v.record); return [2, 3, 4, 5, 6].every(k => x.get(k).length === 1) && v.control.get(1).filter(d => d.has(6)).length === 1; });
const shareWhy = ['person ID', 'person: bad field 6', 'person: bad field 7', 'share listed twice', 'share listed twice', 'received item', 'open card', 'identity: bad field 2', 'device: bad field 6'];
need(shareWhy.length === H.refused.length, 'sharing list');
H.refused.forEach((c, i) => no('sharing: ' + c.name, shareWhy[i], () => openWith(c)));
ok('card of the person whose code was scanned', () => readCard(un(H.card), friend.id).get(1) === 'Ann');
no('card that was swapped on the way', 'another person', () => readCard(un(H.cardSwapped), friend.id));
no('card signed by someone else', 'signature', () => readCard(un(H.cardSignedByOther), friend.id));
ok('letter with an item', () => took.statement.get(8) === 'Example bank' && value(took.item, 'Password') === E.password);
ok('letter that ends a share', () => letter(H.ended, listOf(1n, [gotBefore(7n)])).statement.get(6) === 2n);
ok('letter that says the keys changed', () => letter(H.keysChanged).statement.get(6) === 3n);
const letterWhy = ['letter for another person', 'letter time', 'letter time', 'unknown sender', 'signature', 'signature', 'letter: bad field 6', 'delivery digest', 'another delivery', 'another delivery', 'letter fields', 'letter fields', 'item digest', auth];
need(letterWhy.length === H.lettersRefused.length, 'letter list');
H.lettersRefused.forEach((x, i) => no(x.name, letterWhy[i], () => letter(x.parcel)));
no('letter carried to someone else', auth, () => letter(H.item, listOf(), whoIs(H.stranger)));
no('altered parcel', auth, () => letter(flip(un(H.item), 5000).toString('base64')));
no('parcel of another size', 'parcel', () => letter(un(H.item).subarray(0, 32767).toString('base64')));
no('letter from a person whose keys changed', 'unknown sender', () => letter(H.item, listOf(2n)));
no('letter from a blocked person', 'unknown sender', () => letter(H.item, listOf(3n)));
no('the same letter again', 'old letter', () => letter(H.item, listOf(1n, [gotBefore(7n)])));
no('an old version that arrives late', 'old letter', () => letter(H.item, listOf(1n, [gotBefore(8n)])));
no('letter that expired while it waited', 'letter time', () => letter(H.item, listOf(), friend, now + 3600n));
const newer = letter(H.item, listOf(1n, [gotBefore(6n)])), changedItem = (k, v) => new Map(took.item).set(k, v);
ok('a new item waits for the person', () => mustAsk(took, undefined, 0n) === true);
ok('a newer version of an accepted item needs no question', () => mustAsk(newer, took.item, 2n) === false);
ok('ask if the person changed the item too', () => mustAsk(newer, took.item, 3n) === true);
ok('ask if the website differs', () => mustAsk(newer, changedItem(4, ['other.example']), 2n) === true);
ok('ask if the kind differs', () => mustAsk(newer, changedItem(2, 4n), 2n) === true);
ok('ask again after a share ended', () => mustAsk(letter(H.item, listOf(1n, [gotBefore(6n, 2n, 2n)])), took.item, 2n) === true);
ok('pairing delivers the root', () => same(pair({...file.pairing, vault: file.vault}, un(file.pairing.pairingSecret)), base.root));
no('pairing by someone who has only the X25519 key', auth, () => pair({...file.pairing, vault: file.vault, deviceSeed: flip(un(file.pairing.deviceSeed), 5).toString('base64')}, un(file.pairing.pairingSecret)));
no('pairing by someone who has only the ML-KEM key', auth, () => pair({...file.pairing, vault: file.vault, deviceSeed: flip(un(file.pairing.deviceSeed), 70).toString('base64')}, un(file.pairing.pairingSecret)));
no('pairing from a sponsor who was not in the code', 'wrong sponsor', () => pair({...file.pairing, vault: file.vault, message: file.pairing.otherSponsor}, un(file.pairing.pairingSecret)));
no('pairing meant for another device', 'another device', () => pair({...file.pairing, vault: file.vault, deviceID: file.pairing.sponsorID}, un(file.pairing.pairingSecret)));
no('pairing without the camera secret', auth, () => pair({...file.pairing, vault: file.vault}, zero(32)));
ok('pairing names the starting entry', () => same(parse(parse(un(file.pairing.message))[0]).get(5), base.tip));
// Recovery through trusted people: shares, releases, notices and the wait.
const Q = file.people, senderKey = un(Q.senderID), deal = readDealing(un(Q.dealing)), fresh = {id: un(Q.newDevice.id), seed: un(Q.newDevice.seed)};
const release = (x, device = fresh) => takeRelease(un(x), device), withPeople = recordOf(un(Q.record));
// Check each of the ten possible pairs and triples against signed releases.
{
  const B = file.business, d = readDealing(un(B.dealing)), record = recordOf(un(B.record));
  const rs = B.releases.map(x => release(x));
  ok('business dealing and notice match the owner record', () => {
    currentDealing(d, record);
    return record.get(8)[2] === 3n && same(readNotice(un(B.notice), record).get(3), fresh.id);
  });
  for (let i = 0; i < 5; i++) {
    ok('business share ' + (i + 1), () => {
      const s = takeShare(un(B.shares[i]), un(B.people[i].kemSeed), senderKey, d.get(4)[i]);
      return same(s.dealing.digest, d.digest) && s.parts.length === 6 && s.parts.every(([n, x], j) => n === rs[i].parts[j][0] && same(x, rs[i].parts[j][1]));
    });
    for (let j = i + 1; j < 5; j++) {
      const pair = [rs[i], rs[j]];
      ok('one missing part for business pair ' + [i,j], () => new Map(pair.flatMap(r => r.parts)).size === 9);
      no('business pair ' + [i,j], 'number of releases', () => rootFrom(...pair));
      for (let k = j + 1; k < 5; k++)
        ok('business triple ' + [k,i,j], () => same(rootFrom(rs[k], ...pair), base.root));
    }
  }
  no('business duplicate release', 'same person twice', () => rootFrom(rs[0], rs[0], rs[1]));
  no('business four releases', 'number of releases', () => rootFrom(...rs.slice(0, 4)));
  no('business altered part', 'false part', () => release(B.falsePart));
  no('business releases from different dealings', 'different dealings', () => rootFrom(rs[0], rs[2], release(B.otherDealing)));
  no('mixed family and business releases', 'different dealings', () => rootFrom(rs[0], rs[1], release(Q.releases[0])));
  no('business dealing with three digests', 'dealing lists', () => readDealing(encode(new Map(d).set(5, deal.get(5)))));
  no('business share with family length', 'part size', () => heldParts(d, 5n, zero(64)));
  no('business share for person six', 'person number', () => heldParts(d, 6n, zero(192)));
  const ids = record.get(8)[1], replaced = ids.map(([id, key], i) => [id, i === 4 ? ids[0][1] : key]);
  no('one business signing key under two IDs', 'duplicate trustee key', () => recordOf(encode(new Map(record).set(8, [3n, replaced, 3n]))));
  no('custom four-of-five threshold', 'trustee preset', () => recordOf(encode(new Map(record).set(8, [3n, ids, 4n]))));
  const inconsistent = rs[0].parts.map(([n, x]) => [n, n === 10 ? flip(x, 0) : x]);
  no('conflicting copies of one part', 'inconsistent part', () => rootFrom({...rs[0], parts: inconsistent}, rs[1], rs[2]));
}
for (const i of [0, 1, 2]) ok(`share for person ${i + 1}`, () => takeShare(un(Q.shares[i]), un(Q.seeds[i]), senderKey, deal.get(4)[i]).contents.get(1) === 'Sam');
no('share opened by another person', auth, () => takeShare(un(Q.shares[0]), un(Q.seeds[1]), senderKey));
no('share meant for another person', 'person number', () => takeShare(un(Q.shares[0]), un(Q.seeds[0]), senderKey, deal.get(4)[1]));
no('share from an unknown sender', 'wrong sender', () => takeShare(un(Q.shares[0]), un(Q.seeds[0]), fresh.id));
for (const [i, j] of [[0, 1], [0, 2], [1, 2], [2, 0]]) ok(`people ${i + 1} and ${j + 1} give the root`, () => same(rootFrom(release(Q.releases[i]), release(Q.releases[j])), base.root));
ok('the root from two people opens the vault, and the location comes with it', () => {
  const x = release(Q.releases[0]), root = rootFrom(x, release(Q.releases[2]));
  return readVault({...base, root}).items.size === 7 && same(x.card, un(file.locationCard));
});
no('one person twice', 'same person twice', () => rootFrom(release(Q.releases[0]), release(Q.releases[0])));
no('person who sends a false part', 'false part', () => release(Q.falsePart));
no('person who answers for another', 'wrong person', () => release(Q.otherPerson));
no('releases from two different dealings', 'different dealings', () => rootFrom(release(Q.releases[0]), release(Q.otherDealing)));
no('release made for another device', 'another device', () => release(Q.otherDevice));
ok('dealing matches the current record', () => { currentDealing(deal, withPeople); });
no('dealing after recovery was changed', 'dealing was replaced', () => currentDealing(deal, recordOf(follow(base).raw)));
ok('receipt from a trusted person', () => { const [d, signing, kemKey, signature] = parse(un(Q.receipt)); need(same(d, deal.digest) && listed(deal.get(4), deviceID(signing, kemKey)), 'receipt'); verify(signing, 'receipt', d, signature); });
ok('notice warns the owner of the new device', () => { const n = readNotice(un(Q.notice), withPeople); return same(n.get(3), fresh.id) && n.get(5) - n.get(4) === 4320n; });
no('notice from a stranger', 'wrong person', () => readNotice(un(Q.strangerNotice), withPeople));
no('notice about another dealing', 'dealing was replaced', () => readNotice(un(Q.oldNotice), withPeople));
const case_ = {asked: 1000n, recognised: true, objected: false}, ready = 1000n + 72n * 60n;
ok('share released after the wait', () => { mayRelease(deal, case_, ready); });
no('share released early', 'still waiting', () => mayRelease(deal, case_, ready - 1n));
no('share released to someone not recognised', 'not recognised', () => mayRelease(deal, {...case_, recognised: false}, ready));
no('share released after an objection', 'objected', () => mayRelease(deal, {...case_, objected: true}, ready));
// A log that was sealed again after a change of root.
const G = file.logs, logOf = boxes => readLog(kdf(un(G.root), 'activity', un(file.vault), 32), un(file.vault), un(G.device), un(G.key), 2n, digest(un(boxes[1])),
  d => un(boxes.find(x => same(digest(un(x)), d))));
ok('log still checks after a change of root', () => logOf(G.resealed).length === 2);
no('older log page changed while sealing again', 'log chain', () => logOf(G.changed));
// Extra locks after a device is shut out.
const L = file.locks, lid = un(L.locker), vid = un(file.vault), lockers = x => parse(un(x));
for (const s of L.accepted) ok('extra lock: ' + s.name, () => { checkLocks(lockers(s.before), lockers(s.after), s.shutOut); });
const lockWhy = ['still exposed', 'still exposed', 'saved in an exposed', 'need a new book'];
L.refused.forEach((s, i) => no('extra lock: ' + s.name, lockWhy[i], () => checkLocks(lockers(s.before), lockers(s.after), s.shutOut)));
const openSlot2 = e => unseal(e, 'slot', un(L.slot).subarray(0, 32), cat(vid, lid), un(L.slot).subarray(32));
const openBook2 = k => openBox(KIND.book, kdf(k, 'book', cat(vid, lid), 32), vid, lid, 3n, un(L.book));
ok('renewed locker opens with its new lock', () => same(openBook2(openSlot2(un(L.newExtra))).get(1), lid));
no('renewed locker opened with the old locker key', auth, () => openBook2(un(L.oldKey)));
no('renewed locker opened with the old extra secret', auth, () => openSlot2(un(L.oldExtra)));

// Rules that no file above breaks alone. Each input is right except for one thing.
const sealUp = (key, label, salt, aad, x) => { const k = kdf(key, label, digest(cat(u32(salt.length), salt, aad)), 44), c = createCipheriv('aes-256-gcm', k.subarray(0, 32), k.subarray(32)); c.setAAD(aad); return cat(c.update(x), c.final(), c.getAuthTag()); };
const padTo = (x, size) => cat(u32(x.length), x, zero(size - 4 - x.length)), T = zero(32);
no('sealed value shorter than its tag', 'too short', () => unseal(T, 'box', T, T, zero(15)));
no('CBOR array longer than the message', 'length', () => parse(cat([0x9a], u32(1 << 30))));
no('list where a map belongs', 'is not a map', () => shape([], {}, 'test'));
{
  const data = kdf(T, 'test', T, 32), vault = T, id = E.itemID && un(E.itemID), raw = encode(new Map(opened.items.get('Example bank'))), ctx = context(KIND.item, vault, id, 1n);
  const make = (size, head = header(KIND.item)) => cat(head, T, zero(48), sealUp(data, 'box', T, ctx, padTo(raw, size - 104)));
  ok('item sealed here', () => openItem({data}, vault, id, 1n, make(4096)).get(2) === 1n);
  no('item in a box of another size', 'size', () => openItem({data}, vault, id, 1n, make(5000)));
  no('item with the header of a book', 'header', () => openItem({data}, vault, id, 1n, make(4096, header(KIND.book))));
  const file_ = (size, n = 5) => { const key = data, x = cat(header(KIND.piece), T, sealUp(key, 'box', T, context(KIND.piece, vault, id, 1n), padTo(zero(n), size - 56))), d = digest(x); return [[id, 'a.txt', BigInt(n), key, [d]], vault, {[d.toString('hex')]: x.toString('base64')}]; };
  ok('small file', () => readFile(...file_(16384)).length === 5);
  no('small file in a larger piece than it needs', 'piece size', () => readFile(...file_(65536)));
}
no('file without its key', 'file entry', () => fileEntry([T, 'a.txt', 1n, zero(31), [zero(48)]]));
no('private key of another type', 'private key encoding', () => tlv(Buffer.from([0x31, 0]), 0x30));
no('private key that ends early', 'private key encoding', () => tlv(Buffer.from([0x30, 5, 1]), 0x30));
no('short signature', 'signature size', () => verify(zero(2592), 'head', T, zero(4626)));
no('short KEM message', 'KEM size', () => decapsulate(zero(96), zero(1568)));
{
  const last = un(file.nextAccepted[0].box), at = follow(base), e = openSlotOf(0, base.root, base.vault, 43n, last);
  ok('next entry checked alone', () => { checkEntry(at, 43n, e); });
  no('entry with another parent', 'parent entry', () => checkEntry(at, 43n, {...e, previous: zero(48)}));
  no('entry that skips a number', 'parent entry', () => checkEntry(at, 44n, e));
  const making = file.chainsAccepted.find(c => c.creates), first = openSlotOf(0, un(making.steps[0].root), un(making.vault), 1n, un(making.steps[0].box));
  no('first entry with a parent', 'first entry', () => checkFirst(un(making.steps[0].root), un(making.vault), {...first, previous: digest(T)}));
  no('approval with three parts', 'approval', () => { const c = openSlotOf(0, base.root, base.vault, 43n, un(file.nextAccepted.find(x => x.name === 'clean up').box)); return checkEntry(at, 43n, {...c, entry: new Map(c.entry).set(8, [c.entry.get(8)[0].slice(0, 3)])}); });
  no('entry of another size', 'size', () => previousOf(last.subarray(0, 30000)));
  no('entry with the header of a book', 'header', () => previousOf(cat(header(KIND.book), last.subarray(8))));
  no('short tip', 'tip size', () => readTip(zero(55)));
  const newest = readTip(base.tip).digest.toString('hex');
  no('other bytes in place of the newest entry, without a history', 'digest', () => follow({...base, accepted: undefined, store: {...file.store, [newest]: flip(un(file.store[newest]), -1).toString('base64')}}));
  no('history of another root', 'root commitment', () => readVault({...base, root: T, at}));
  no('reader missing from the device list', 'reader is not in', () => readVault({...base, at: {...at, raw: encode(new Map(recordOf(at.raw)).set(18, [T]))}}));
}
for (const [name, i] of [['name', 0], ['version', 4], ['suite', 6], ['last byte', 7]]) no('unlock box with another ' + name, 'unlock header', () => unlock(flip(u.box, i), u.password, u.secret));
no('kit with a character missing', 'kit length', () => half(k1.slice(0, -1)));
no('kit with a letter that is never used', 'kit character', () => half('U' + k1.slice(1)));
no('message with a further part', 'message', () => envelope(encode([...parse(un(file.delivery.message)), T]), 1));
no('card with a further part', 'card', () => readCard(encode([T, T, T]), T));
no('letter with a further part', 'letter', () => {
  const x = un(H.item), kem = x.subarray(8, 1608), key = decapsulate(friend.kemSeed, kem), aad = cat(x.subarray(0, 8), friend.id), plain = body(unseal(key, 'letter', kem, aad, x.subarray(1608)));
  return letter(cat(x.subarray(0, 1608), sealUp(key, 'letter', kem, aad, padTo(encode([...plain, T]), x.length - 1624))).toString('base64'));
});
no('welcome for another connection', 'welcome', () => serviceKeys(con, hi[0], hi[1], flip(hi[2], 10)));
no('welcome with a further byte', 'welcome', () => serviceKeys(con, hi[0], hi[1], cat(hi[2], [0])));
{
  const text_ = Buffer.from('{"op":"status"}'), frame = (size, dirty) => { const head = cat(serviceHeader(7), con.id, u64(1)), x = padTo(text_, size); if (dirty) x[size - 1] = 1; return cat(head, sealUp(sk.toHost, 'frame', u64(1), head, x)); };
  ok('request sealed here', () => openFrame(con, sk.toHost, 7, 1, frame(1024)).op === 'status');
  no('request with more padding than needed', 'padding', () => openFrame(con, sk.toHost, 7, 1, frame(2048)));
  no('request with something in its padding', 'padding', () => openFrame(con, sk.toHost, 7, 1, frame(1024, true)));
}
no('name of a login with too little chance', 'random', () => loginName('0000000000', 1n, zero(4)));
no('secret that is not in the item', 'no such value', () => secretHeader(new Map([...payRule, [4, [1n, 'Another', 'authorization', '']]]), payItem));
no('user name with a colon', 'user name', () => { const c = named('customers'); return secretHeader(ruleOf('customers'), new Map([...c, [5, c.get(5).map(v => v[2] === ruleOf('customers').get(4)[1] ? [v[0], v[1], v[2], Buffer.from('a:b')] : v)]])); });
no('yes for an application that is not active', 'application', () => checkYes(new Map(svc.control).set(3, openWith(V.suspended).control.get(3)), yes_, asks[0], minuteNow, scope));
no('change that skips a revision', 'something else', () => checkRotation(mail, new Map(A1).set(3, 6n), svc.control, C1, minuteNow));
no('change that also alters the user name', 'something else', () => checkRotation(mail, new Map(A1).set(5, [[user[0], user[1], user[2], Buffer.from('eve')], ...A1.get(5).slice(1)]), svc.control, C1, minuteNow));
no('change of an item with two current passwords', 'current value', () => checkRotation(withVals(mail, [[2n, 'synthetic-mail-2'], [2n, 'synthetic-mail-1']], 4n), A1, svc.control, C1, minuteNow));
no('change that forgets when the next one is due', 'next time', () => checkRotation(A1, A2, C1, new Map(C2).set(11, [new Map(C2.get(11)[0]).set(4, minuteNow)]), minuteNow));
no('change that renews a one-use approval', 'approval was renewed', () => checkRotation(mail, A1, svc.control, new Map(C1).set(5, [new Map([[4, mail.get(1)], [8, 5n]])]), minuteNow));
{
  const keys = (xs, rev) => new Map([...mail, [2, 2n], [3, rev], [5, [user, ...xs.map(([s, k]) => [s, 7n, 'Password', kdf(T, k, T, 32)])]]]), before = keys([[1n, 'new'], [2n, 'now'], [3n, 'old']], 5n);
  ok('last step for a wrapping key', () => { checkRotation(before, keys([[2n, 'new'], [3n, 'now'], [3n, 'old']], 6n), C1, C2, minuteNow); });
  no('last step that drops an old wrapping key', 'old key was dropped', () => checkRotation(before, keys([[2n, 'new'], [3n, 'now']], 6n), C1, C2, minuteNow));
}
const dealt = (k, v) => encode(new Map(parse(un(Q.dealing))).set(k, v));
no('dealing with two people', 'dealing lists', () => readDealing(dealt(4, deal.get(4).slice(0, 2))));
no('dealing with two parts', 'dealing lists', () => readDealing(dealt(5, deal.get(5).slice(0, 2))));
for (const hours of [23n, 721n]) no(`waiting period of ${hours} hours`, 'waiting period', () => readDealing(dealt(6, hours)));
for (const n of [0n, 4n]) no('parts for person ' + n, 'person number', () => heldParts(deal, n, zero(64)));
no('one part in place of two', 'part size', () => heldParts(deal, 1n, zero(32)));
no('parts that make another root', 'root commitment', () => { const [a, b] = [0, 1].map(i => release(Q.releases[i])); return rootFrom({...a, dealing: Object.assign(new Map(a.dealing).set(3, zero(48)), {digest: a.dealing.digest})}, b); });
console.log(`${passed} format checks passed${process.exitCode ? ', with failures' : ''}`);
