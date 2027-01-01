// Reference verifier for synthetic test data. Uses Node and OpenSSL 3.5+.
import {un, cat, u64, same, zero, need, digest, hash, kdf, unseal, parse, bytes, num, link, shape, req, ordered, KIND, header, context, sizeOK, body, openBox, verify, decapsulate, encode, listed, sortBytes, keyDigest, deviceID, text, list, bool, opt} from './primitives.mjs';

// One-based person numbers excluded from each part, in wire order.
const layouts = new Map([
  [3, {required: 2, excluded: [[1], [2], [3]]}],
  [5, {required: 3, excluded: [[1,2], [1,3], [1,4], [1,5], [2,3], [2,4], [2,5], [3,4], [3,5], [4,5]]}],
]);
function trusteeLayout(profile) {
  const [, ids, count] = profile, layout = layouts.get(ids?.length);
  need(profile.length === 3 && list(ids) && layout && count === BigInt(layout.required), 'trustee preset');
  need(ids.every(x => list(x) && x.length === 2 && bytes(32)(x[0]) && bytes(48)(x[1])), 'trusted people');
  ordered(ids, x => x[0], 'trusted people');
  need(new Set(ids.map(x => x[1].toString('hex'))).size === ids.length, 'duplicate trustee key');
  return layout;
}
function recoveryProfile(x) {
  if (!list(x)) return false;
  if (x[0] !== 3n) return x.length === 1 && [0n, 1n, 2n].includes(x[0]);
  trusteeLayout(x);
  return true;
}
const recordShape = raw => shape(parse(raw), {1: req(bytes(32)), 2: req(bytes(32)), 3: req(num), 4: req(bytes(48)), 5: req(bytes(32)), 6: req(num),
  7: req(num), 8: req(recoveryProfile), 9: req(bytes(48)), 10: req(bytes(48)), 11: req(list), 12: req(list), 13: req(list), 14: req(list), 15: req(bool),
  16: req(num), 17: req(list), 18: opt(x => list(x) && x.length > 0)}, 'record');
const readersOf = r => r.get(18) ?? [];
const ROLE = {owner: 1n, membership: 2n, relocation: 3n, 'fewer-copies': 4n, loss: 5n, independent: 6n, resolution: 7n, handoff: 8n, fence: 9n};

// Checks one entry against the record and digest before it (section 6).
// Role 1 is always there, and each role has one key.
const approverList = xs => need(list(xs) && xs.every((x, i) => list(x) && x.length === 2 && num(x[0]) && x[0] >= 1n && x[0] <= 9n && bytes(48)(x[1]) &&
  (!i || xs[i - 1][0] < x[0])) && xs[0]?.[0] === 1n, 'approver roles');
// Validate a snapshot even when it was the starting point after history cleanup.
function recordOf(raw) {
  const r = recordShape(raw);
  for (const field of [11, 12, 13, 18]) {
    const ids = r.get(field) ?? [];
    need(ids.every(bytes(field === 11 ? 48 : 32)), 'record ID size');
    ordered(ids, id => id, 'record IDs');
  }
  const devices = [...r.get(12), ...r.get(13), ...readersOf(r)];
  const unique = ids => new Set(ids.map(x => x.toString('hex'))).size === ids.length;
  need(unique(devices), 'overlapping device lists');
  const [copies, stores] = r.get(14);
  need(r.get(14).length === 2 && num(copies) && list(stores) && copies >= 1n &&
    copies <= stores.length && stores.every(bytes(32)) && unique(stores), 'storage policy');
  approverList(r.get(17));
  if (r.get(8)[0] === 3n) {
    const trustees = r.get(8)[1];
    need(!trustees.some(([id]) => listed(devices, id)), 'trusted person as a device');
    need(!trustees.some(([, key]) => r.get(17).some(([, d]) => same(d, key))), 'one key in both roles');
  }
  return r;
}

function checkEntry(before, number, {previous, entry}) {
  const e = shape(entry, {1: req(bytes()), 2: opt(list), 3: opt(bytes()), 4: opt(bytes(4627)), 5: opt(bytes(2592)), 6: opt(bytes(1600)), 7: opt(bytes()), 8: opt(list)}, 'entry');
  need(same(previous, before.digest) && number === before.number + 1n, 'parent entry');
  const hasHead = e.has(3), hasPlan = e.has(7);
  need([4, 5, 6].every(k => e.has(k) === hasHead) && e.has(8) === hasPlan && (hasHead || hasPlan), 'entry fields');
  const old = recordOf(before.raw), expected = new Map(old), oldDigest = hash('record', before.raw);
  const live = id => listed(old.get(12), id) && !listed(old.get(13), id) && !old.get(15);
  const set = (k, v) => expected.set(k, v);
  let signer, handed = [];
  if (hasHead) {
    const h = shape(parse(e.get(3)), {1: req(bytes(32)), 2: req(num), 3: req(bytes(48)), 4: opt(bytes(48)), 5: req(num), 6: req(bytes(32)), 7: opt(bytes(48))}, 'head');
    need(h.has(4) && h.has(7) && same(h.get(1), old.get(2)) && h.get(2) === old.get(3) + 1n && same(h.get(4), old.get(4)) &&
      h.get(5) === old.get(6) && same(h.get(7), oldDigest), 'head names another record');
    signer = h.get(6);
    need(same(deviceID(e.get(5), e.get(6)), signer), 'signer keys');
    verify(e.get(5), 'head', e.get(3), e.get(4));
    set(3, h.get(2)); set(4, h.get(3));
  }
  if (!hasPlan) need(live(signer), 'signer is not a live writer');
  else {
    const p = shape(parse(e.get(7)), {1: req(bytes(48)), 2: req(num), 3: req(list), 4: req(bytes(32)), 5: req(list), 6: req(bytes(48)), 7: req(num)}, 'plan');
    need(same(p.get(1), oldDigest), 'plan names another record');
    const act = Number(p.get(2)), args = p.get(3), given = new Map();
    let last;
    for (const x of e.get(8)) {
      need(list(x) && x.length === 4 && text(x[0]) && x.slice(1).every(bytes()), 'approval');
      const at = cat(x[0], [0], x[1]);
      need(!last || Buffer.compare(last, at) < 0, 'approval order');
      last = at;
      given.set(x[0], [...given.get(x[0]) ?? [], x]);
    }
    const used = new Set();
    const approved = (role, allowed) => {
      const name = 'plan/' + role, xs = given.get(name) ?? [];
      need(xs.length === 1, 'missing approval ' + role);
      need(allowed(xs[0]), 'wrong key for ' + role);
      verify(xs[0][1], name, e.get(7), xs[0][3]);
      used.add(name);
    };
    const role = name => approved(name, x => old.get(17).some(([n, d]) => n === ROLE[name] && same(d, keyDigest(x[1]))));
    const device = (name, ok) => approved(name, x => ok(deviceID(x[1], x[2])));
    // Several people sign for the same purpose, each once.
    const people = (role, count, allowed) => {
      const name = 'plan/' + role, xs = given.get(name) ?? [];
      need(xs.length === count, 'number of ' + role + ' approvals');
      for (const x of xs) {
        const id = deviceID(x[1], x[2]);
        need(allowed.some(([who, d]) => same(who, id) && same(d, keyDigest(x[1]))), 'wrong key for ' + role);
        need(!old.get(17).some(([, d]) => same(d, keyDigest(x[1]))), 'one key in both roles');
        verify(x[1], name, e.get(7), x[3]);
      }
      used.add(name);
    };
    const trusted = old.get(8)[0] === 3n ? old.get(8)[1] : [];
    const recovery = () => {
      const kind = old.get(8)[0];
      if (kind === 3n) return people('trustee', Number(old.get(8)[2]), trusted);
      need(kind === 1n || kind === 2n, 'recovery profile');
      approved('recovery', x => same(keyDigest(x[1]), old.get(10)));
      if (kind === 2n) role('independent');
    };
    const moveOff = () => role(given.has('plan/handoff') ? 'handoff' : 'fence');
    const movesRegister = !same(p.get(4), old.get(5)), movesStorage = !same(encode(p.get(5)), encode(old.get(14)));
    const relocate = () => { role('relocation'); if (p.get(5)[0] < old.get(14)[0]) role('fewer-copies'); };
    const [first, second] = args;
    need(act >= 1 && act <= 14 && hasHead === [3, 4, 5, 7, 8, 13].includes(act), 'action');
    const readers = readersOf(old), setReaders = xs => xs.length ? set(18, sortBytes(xs)) : expected.delete(18), without = (xs, id) => xs.filter(x => !same(x, id));
    need([6, 7].includes(act) || !old.get(15), 'frozen');
    if (![1, 7].includes(act)) need(!movesRegister, 'register change');
    if (![2, 7].includes(act)) need(!movesStorage, 'storage change');
    const replaceRoot = (kept, reading = []) => {
      const spent = [old.get(9), old.get(10), ...old.get(11)];
      need(!same(args[1], args[2]) && !listed(spent, args[1]) && !listed(spent, args[2]) && same(signer, first), 'fresh root');
      set(7, old.get(7) + 1n); set(9, args[1]); set(10, args[2]);
      set(11, sortBytes([old.get(9), old.get(10), ...old.get(11)]));
      set(12, kept);
      set(13, sortBytes([...old.get(13), ...[...old.get(12), ...readers].filter(x => !listed(kept, x) && !listed(reading, x))]));
      setReaders(reading);
    };
    if ([1, 2, 6, 9, 10].includes(act)) need(args.length === 0, 'unexpected plan parameters');
    if (act === 1) { need(movesRegister, 'same register'); role('owner'); moveOff(); }
    if (act === 2) { need(movesStorage, 'same storage'); role('owner'); relocate(); }
    if (act === 3 || act === 4 || act === 13) {
      need(args.length === 2 && same(signer, first) && live(first) && !same(first, second) && !listed(old.get(13), second), 'sponsor');
      const writes = listed(old.get(12), second), reads = listed(readers, second);
      need(act === 3 ? !writes : act === 4 ? writes || reads : !reads, 'target');
      need(!listed(trusted.map(x => x[0]), second), 'trusted person as a device');
      role('owner'); role('membership');
      if (act !== 4) device('joining', id => same(id, second));
      set(12, act === 3 ? sortBytes([...old.get(12), second]) : without(old.get(12), second));
      setReaders(act === 13 ? [...readers, second] : without(readers, second));
      if (act === 4) set(13, sortBytes([...old.get(13), second]));
    }
    if (act === 5) {
      need(live(signer) && args.length === 2, 'writer');
      need(args.every(xs => list(xs) && xs.every(bytes(48)) && ordered(xs, x => x, 'losses')) && first.length > 0, 'loss list');
      role('owner'); role('loss'); }
    if (act === 6) { need(old.get(15), 'not frozen'); role('owner'); }
    if (act === 7) {
      need(args.length === 4 && !listed(old.get(12), first) && !listed(old.get(13), first) && !listed(readers, first), 'recovering device');
      need(!listed(trusted.map(x => x[0]), first), 'trusted person as a device');
      recovery();
      if (movesRegister || movesStorage) relocate();
      if (movesRegister) moveOff();
      approverList(args[3]);
      need(args[3].every(([, d]) => !listed(old.get(11), d)), 'retired approver');
      need(args[3].every(([, d]) => !listed(trusted.map(x => x[1]), d)), 'trusted person as an approver');
      replaceRoot([first]); set(17, args[3]);
    }
    if (act === 8) {
      need([4, 5].includes(args.length) && live(first), 'rotating device');
      const kept = ordered(args[3], x => x, 'kept devices'), reading = ordered(args[4] ?? [], x => x, 'kept readers');
      need(args.length === 4 || reading.length > 0 && reading.every(x => listed(readers, x)), 'kept reader');
      need(listed(kept, first) && kept.every(live), 'kept device');
      role('owner');
      if (given.has('plan/cosigner')) device('cosigner', id => live(id) && !same(id, first)); else recovery();
      replaceRoot(kept, reading);
      handed = sortBytes([...kept.filter(x => !same(x, first)), ...reading]);
    }
    if (act === 11) {
      const [id, profile, credential] = args, was = old.get(8)[0], kind = profile?.[0];
      need(args.length === 3 && live(id) && recoveryProfile(profile) && (was !== 0n || kind !== 0n), 'recovery change');
      need(bytes(48)(credential) && !listed([old.get(9), old.get(10), ...old.get(11)], credential), 'fresh credential');
      role('owner');
      device('writer', x => same(x, id));
      if (kind === 3n) {
        const ids = profile[1];
        need(!ids.some(([x]) => listed(old.get(12), x) || listed(old.get(13), x) || listed(readers, x)), 'trusted person as a device');
        need(!ids.some(([, d]) => listed(old.get(11), d)), 'retired key');
        people('new-trustee', ids.length, ids);
      } else if (kind !== 0n) approved('new-recovery', x => same(keyDigest(x[1]), credential));
      if (was !== 0n) recovery();
      else if (given.has('plan/cosigner')) device('cosigner', x => live(x) && !same(x, id));
      else {
        role('independent');
        need(!same(given.get('plan/independent')[0][1], given.get('plan/owner')[0][1]), 'one key in both roles');
      }
      set(7, old.get(7) + 1n); set(8, profile); set(10, credential); set(11, sortBytes([old.get(10), ...old.get(11)]));
    }
    // Both operations authorize against the previous record, never the proposed one.
    const previousRoles = old.get(17), keys = previousRoles.map(x => x[1]);
    const has = (n, d) => previousRoles.some(x => x[0] === n && same(x[1], d));
    const viaRecovery = () => { need(!listed(keys, old.get(10)), 'one key in both roles'); recovery(); };
    const vouched = () => approved('other-approver', x => { const d = keyDigest(x[1]); return (has(2n, d) || has(6n, d)) && !has(1n, d); });
    const ownerAndSecond = () => { role('owner'); given.has('plan/other-approver') ? vouched() : viaRecovery(); };
    if (act === 12) {
      const [id, lost, fresh] = args;
      need(args.length === 3 && live(id) && bytes(48)(lost) && listed(keys, lost), 'approver change');
      need(bytes(48)(fresh) && !listed([...keys, old.get(9), old.get(10), ...old.get(11)], fresh), 'fresh approver');
      need(!listed(trusted.map(x => x[1]), fresh), 'trusted person as an approver');
      need(!e.get(8).some(x => same(keyDigest(x[1]), lost)), 'lost key signed');
      device('writer', x => same(x, id));
      approved('new-approver', x => same(keyDigest(x[1]), fresh));
      if (has(1n, lost)) { viaRecovery(); vouched(); }
      else ownerAndSecond();
      set(11, sortBytes([lost, ...old.get(11)]));
      set(17, old.get(17).map(([n, d]) => [n, same(d, lost) ? fresh : d]));
    }
    if (act === 14) {
      need(args.length === 2 && bytes(32)(first) && live(first), 'role change writer');
      approverList(second);
      need(has(1n, second[0][1]), 'owner must stay');
      need(!same(encode(previousRoles), encode(second)), 'same roles');
      const forbidden = [old.get(9), old.get(10), ...old.get(11), ...trusted.map(x => x[1])];
      need(second.every(([, d]) => !listed(forbidden, d)), 'ineligible role key');
      const separate = n => second.some(([r, d]) => r === n && !has(1n, d));
      if (old.get(8)[0] === 0n) need(separate(2n) || separate(6n), 'no second approver');
      if (old.get(8)[0] === 2n) need(separate(6n), 'independent recovery role');
      device('writer', x => same(x, first));
      ownerAndSecond();
      // A recipient proves possession once even when it gains several roles.
      const gains = new Set(second.filter(([r, d]) => !has(r, d)).map(([, d]) => d.toString('hex')));
      const purpose = 'plan/new-approver', accepts = given.get(purpose) ?? [];
      need(!e.get(8).some(([p, key]) => p !== purpose && gains.has(keyDigest(key).toString('hex'))), 'recipient authorized own grant');
      for (const [, key, kem, signature] of accepts) {
        need(!kem.length && gains.delete(keyDigest(key).toString('hex')), 'unexpected role acceptance');
        verify(key, purpose, e.get(7), signature);
      }
      need(!gains.size, 'missing role acceptance');
      used.add(purpose);
      const retired = [...old.get(11)];
      for (const d of keys) if (!second.some(x => same(x[1], d)) && !listed(retired, d)) retired.push(d);
      set(11, sortBytes(retired));
      set(17, second);
    }
    if (old.get(15)) { role('resolution'); if (!used.has('plan/fence')) role('fence'); }
    if (act === 10) need(['resolution', 'fence'].every(n => old.get(17).some(([r]) => r === ROLE[n])), 'nobody could unfreeze');
    if (act === 9 || act === 10) {
      device('writer', live);
      act === 9 ? set(16, old.get(16) + 1n) : set(15, true);
    } else { set(6, old.get(6) + 1n); set(15, false); set(5, p.get(4)); set(14, p.get(5)); }
    need(same(p.get(6), expected.get(4)), 'plan names another cover');
    need([...given.keys()].every(k => used.has(k)), 'extra approval');
  }
  const hands = e.has(2) ? ordered(e.get(2), x => x[0], 'handovers') : [];
  need(hands.length === handed.length && e.has(2) === hands.length > 0 && hands.every((x, i) =>
    x.length === 3 && same(x[0], handed[i]) && bytes(1600)(x[1]) && bytes(48)(x[2])), 'handovers');
  need(same(encode(expected), e.get(1)), 'record is not the result of this change');
  return recordOf(e.get(1));
}
// Checks the entry that creates a vault. It proves nothing about who made it.
function checkFirst(root, vault, {previous, entry}) {
  need(same(previous, zero(48)), 'first entry');
  const e = shape(entry, {1: req(bytes()), 3: req(bytes()), 4: req(bytes(4627)), 5: req(bytes(2592)), 6: req(bytes(1600))}, 'first entry');
  const r = recordOf(e.get(1)), id = deviceID(e.get(5), e.get(6)), none = r.get(8)[0] === 0n;
  const h = shape(parse(e.get(3)), {1: req(bytes(32)), 2: req(num), 3: req(bytes(48)), 5: req(num), 6: req(bytes(32))}, 'head');
  need(same(r.get(2), vault) && same(h.get(1), vault) && same(h.get(6), id) && h.get(2) === 1n && h.get(5) === 0n && same(h.get(3), r.get(4)), 'first head');
  verify(e.get(5), 'head', e.get(3), e.get(4));
  need(r.get(12).length === 1 && same(r.get(12)[0], id), 'first writer');
  need([[3, 1n], [6, 1n], [7, 0n], [15, false], [16, 1n]].every(([k, v]) => r.get(k) === v) && !r.get(11).length && !r.get(13).length && !r.has(18), 'first values');
  need(same(hash('root', cat(vault, root)), r.get(9)), 'root commitment');
  need(none === same(r.get(10), zero(48)) && r.get(8).length === 1 && r.get(8)[0] <= 2n, 'first recovery');
  return r;
}
const previousOf = x => { need(sizeOK(KIND.entry, x.length), 'size'); need(same(x.subarray(0, 8), header(KIND.entry)), 'header'); return x.subarray(8, 56); };
// Opens one entry box through its first or second slot (0 or 1).
function openSlotOf(slot, root, vault, number, x) {
  const previous = previousOf(x), salt = x.subarray(56, 88), aad = cat(context(KIND.entry, vault, zero(32), number), previous);
  const key = unseal(kdf(root, 'record', vault, 32), ['entry-after', 'entry-before'][slot], salt, aad, x.subarray(136 + 48 * slot, 184 + 48 * slot));
  need(same(hash('entry-key', cat(salt, key)), x.subarray(88, 136)), 'entry key check');
  return {previous, key, entry: body(unseal(key, 'box', salt, aad, x.subarray(232)))};
}
const readTip = x => { need(x.length === 56, 'tip size'); return {number: x.readBigUInt64BE(0), digest: x.subarray(8)}; };

// Where a device without a history starts: the oldest entry that is still
// there, opens with its root and has a head statement. That is entry 1, the
// entry that made this root, or a later one if older entries were cleaned up.
function start({root, vault, tip, store}) {
  const opens = (slot, number, x) => { try { return openSlotOf(slot, root, vault, number, x); } catch (e) { if (!e.message.includes('authenticate data')) throw e; } };
  let {number, digest: d} = readTip(tip), found;
  for (; number > 0n; number--) {
    const x = store[d.toString('hex')] && un(store[d.toString('hex')]);
    if (!x) break;
    need(same(digest(x), d), 'digest');
    const opened = opens(0, number, x);
    if (opened?.entry.has(3)) found = {number, digest: d, opened};
    if (number === 1n && opened) return {number: 0n, digest: zero(48), root};
    if (opened && !opens(1, number, x)) break;
    d = previousOf(x);
  }
  need(found, 'no entry to start at');
  const e = found.opened.entry, record = recordOf(e.get(1)), h = parse(e.get(3)), signer = deviceID(e.get(5), e.get(6));
  verify(e.get(5), 'head', e.get(3), e.get(4));
  need(same(h.get(6), signer) && listed(record.get(12), signer) && same(h.get(1), vault) && same(h.get(3), record.get(4)) && h.get(2) === record.get(3), 'starting entry');
  need(same(record.get(2), vault) && same(hash('root', cat(vault, root)), record.get(9)), 'root commitment');
  return {number: found.number, digest: found.digest, raw: e.get(1), head: e.get(3), root};
}
// Follows the history from the last accepted tip to the offered one. A device
// without one starts as above. At a change of root it uses newRoot if it made
// the change itself. Otherwise it opens its own handover.
function follow({root, newRoot, device, vault, accepted, tip, store}) {
  const offered = readTip(tip);
  let at = accepted ? {...readTip(accepted.tip), raw: accepted.record, head: accepted.head, root} : start({root, vault, tip, store});
  need(offered.number >= at.number, 'rollback');
  const chain = [];
  let {digest: d} = offered;
  for (let number = offered.number; number > at.number; number--) {
    const x = store[d.toString('hex')] && un(store[d.toString('hex')]);
    need(x && same(digest(x), d), 'missing entry');
    chain.unshift({number, digest: d, x});
    d = previousOf(x);
  }
  need(same(d, at.digest), 'fork');
  for (const {number, digest: d, x} of chain) {
    let now = at.root, opened;
    try { opened = openSlotOf(0, now, vault, number, x); } catch (e) {
      if (!e.message.includes('authenticate data')) throw e;
      opened = openSlotOf(1, now, vault, number, x);
      now = undefined;
    }
    const record = number === 1n ? checkFirst(at.root, vault, opened) : checkEntry(at, number, opened);
    const commitment = record.get(9);
    if (!now) {
      now = newRoot;
      if (!now) {
        need(device && listed([...record.get(12), ...readersOf(record)], device.id), 'this device was removed');
        const [, kem, sealed] = opened.entry.get(2).find(h => same(h[0], device.id));
        now = unseal(cat(decapsulate(device.seed, kem), at.root), 'handover', kem, cat(vault, device.id, commitment, u64(number)), sealed);
      }
    }
    need(same(hash('root', cat(vault, now)), commitment), 'root commitment');
    // Both slots must work, or some other device would be locked out.
    need([openSlotOf(0, now, vault, number, x), openSlotOf(1, at.root, vault, number, x)].every(o => same(o.key, opened.key)), 'entry slots');
    at = {number, digest: d, raw: opened.entry.get(1), head: opened.entry.get(3) ?? at.head, root: now};
  }
  return at;
}
// A new device has no history, so it compares independent registers.
function freshTip(main, mirrors) {
  const m = readTip(main);
  for (const x of mirrors.map(readTip)) need(x.number < m.number || x.number === m.number && same(x.digest, m.digest), 'mirror disagrees');
  return main;
}

// One device's log, newest page first. Pages link to signed contents, so
// sealing them again under a new root leaves the links intact.
function readLog(key, vault, id, signing, number, address, fetch) {
  const pages = [];
  for (let expected; number > 0n; number--) {
    const x = shape(openBox(KIND.activity, key, vault, id, number, fetch(address)), {1: req(bytes()), 2: req(bytes(4627)), 3: opt(bytes(48))}, 'activity');
    const s = shape(parse(x.get(1)), {1: req(bytes(32)), 2: req(bytes(32)), 3: req(num), 4: opt(bytes(48)), 5: req(list), 6: req(num)}, 'log');
    need(same(s.get(1), vault) && same(s.get(2), id) && s.get(3) === number && s.has(4) === (number > 1n) && x.has(3) === (number > 1n), 'log identity');
    need(!expected || same(hash('log', x.get(1)), expected), 'log chain');
    need(!pages.length || pages[0].get(6) === s.get(6) + BigInt(pages[0].get(5).length), 'log count');
    verify(signing, 'activity', x.get(1), x.get(2));
    pages.unshift(s);
    expected = s.get(4); address = x.get(3);
  }
  return pages;
}
// Lockers with an extra lock, from one cover sheet to the next.
function checkLocks(before, after, shutOut) {
  for (const l of before) {
    const n = after.find(x => same(x.get(1), l.get(1)));
    if (!l.has(4) || !n) continue;
    const same_ = (k, f) => same(f(l.get(k)), f(n.get(k) ?? null)), newSlot = !n.has(4) || !same(l.get(4), n.get(4)), newBook = !same_(3, encode);
    if (newSlot) need(newBook && !n.has(5), 'new keys need a new book');
    else {
      need(!(shutOut || l.has(5)) || n.has(5), 'locker is still exposed');
      need(!l.has(5) || !newBook, 'saved in an exposed locker');
    }
  }
}

// A witness certificate: enough valid votes from different members of the group.
function certified(raw, registerID) {
  const [group, statement, votes] = parse(raw), [needed, members] = parse(group), [id, slot, tip] = parse(statement);
  need(same(hash('witnesses', group).subarray(0, 32), registerID) && same(id, registerID), 'witness group');
  ordered(members, x => x, 'witnesses');
  const seen = new Set();
  for (const [key, signature] of votes) {
    const d = keyDigest(key);
    need(listed(members, d), 'not a witness');
    need(!seen.has(d.toString('hex')), 'same witness twice');
    seen.add(d.toString('hex'));
    verify(key, 'witness', statement, signature);
  }
  need(BigInt(seen.size) >= needed && needed > 0n, 'too few witnesses');
  return {slot, tip};
}

export {readersOf, certified, recordOf, ROLE, approverList, checkEntry, checkFirst, previousOf, openSlotOf, readTip, start, follow, freshTip, readLog, checkLocks, layouts, recoveryProfile};
