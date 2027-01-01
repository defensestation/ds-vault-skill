// Check each handoff against the last accepted record, even across recovery.
// The harness verifies storage with the synthetic kit independently of app responses.
import {readFileSync, readdirSync} from 'node:fs';
import {join} from 'node:path';
import {b64, need, un} from './common.mjs';

export function register(storage) {
  const base = join(storage, 'vaults-1');
  const ids = readdirSync(base).filter(x => /^[a-f0-9]{64}$/.test(x));
  need(ids.length === 1, 'expected one folder register');
  const folder = join(base, ids[0]), raw = readFileSync(join(folder, 'register'));
  need(raw.length === 64, 'register length');
  return {folder, raw, id: Buffer.from(ids[0], 'hex'), slot: raw.readBigUInt64BE(), tip: raw.subarray(8)};
}

// action is 0 for an ordinary write, 3 for enrollment, 7 for recovery.
// With no requested change the app may still flush activity.
export function checkpoint(R, storage, sheets, before, action, writer) {
  const reg = register(storage), vault = un(sheets.vault);
  need(vault.length === 32 && sheets.halves?.length === 2, 'invalid vault ID or kit');
  const root = R.joinKit(1, ...sheets.halves);
  const store = new Proxy({}, {get(_, name) {
    need(/^[a-f0-9]{96}$/.test(name), 'bad address');
    return b64(readFileSync(join(reg.folder, 'boxes', name.slice(0, 2), name)));
  }});
  const input = {vault, root, store, tip: reg.tip};
  const {number} = R.readTip(reg.tip);
  if (!before) {
    need(number === 1n && reg.slot === 1n, 'creation must start at entry and slot 1');
  } else {
    need(reg.id.equals(before.id) && vault.equals(before.vault), 'a different vault or register appeared');
    const advance = number - before.at.number;
    // The harness exclusively controls this folder with no failed swaps.
    // Slot continuity is a test expectation, never evidence of valid history.
    need(advance >= 0n && reg.slot === before.slot + advance, 'rollback or inconsistent register slot');
    if (action !== undefined) need(advance > 0n, 'operation never committed');
    need(root.equals(before.root) === (action !== 7), 'unexpected root or recovery reused the root');
    input.accepted = {tip: before.tip, record: before.at.raw, head: before.at.head};
  }
  const at = R.follow({...input, root: before?.root ?? root, newRoot: action === 7 ? root : undefined});
  const v = R.readVault({...input, at});
  need(v.record.get(5).equals(reg.id), 'register ID differs from signed record');
  need(v.closed.length === 0, 'closed locker');
  // This scenario identifies its test items by name. Other vaults may repeat names.
  need(new Set(v.items.keys()).size === v.items.size, 'ambiguous test item name');
  if (before) {
    R.checkPlaces(before.control, v.control, v.record);
    // Check every intermediate signer and plan, including any activity-only saves.
    let digest = at.digest, plans = 0;
    for (let n = number; n > before.at.number; n--) {
      const box = un(store[digest.toString('hex')]);
      const {entry, previous} = R.openSlotOf(0, root, vault, n, box);
      const signer = R.parse(entry.get(3)).get(6);
      need(signer.equals(writer ?? v.record.get(12)[0]), 'wrong device signed the save');
      if (entry.has(7)) {
        need(R.parse(entry.get(7)).get(2) === BigInt(action ?? 0), 'unexpected administrative action');
        plans++;
      }
      digest = previous;
    }
    need(plans === (action === 3 || action === 7 ? 1 : 0), 'wrong number of administrative actions');
  }
  if (action === 7) {
    need(v.record.get(12).length === 1 && !R.readersOf(v.record).length, 'recovery retained old devices');
    need(before.record.get(12).every(id => R.listed(v.record.get(13), id)), 'old writer was not blocked');
    need(!before.record.get(10).equals(v.record.get(10)), 'recovery credential unchanged');
  }
  return {...reg, ...v, root, at, recordDigest: b64(R.hash('record', at.raw))};
}

export function verifyItems(R, v, login, secret, before, editing = false) {
  need(v.items.size === Number(!!login) + Number(!!secret), 'unexpected item count');
  for (const x of [login, secret].filter(Boolean)) {
    const item = v.items.get(x.name), kind = x === login ? 1n : 2n;
    need(item?.get(2) === kind && item.get(4).includes(x.host), 'item kind or destination');
    const value = type => {
      const fields = item.get(5).filter(([state, t]) => state === 2n && t === type);
      need(fields.length === 1, 'missing or ambiguous current value');
      return fields[0][3];
    };
    if (x === login) need(value(1n).equals(Buffer.from(x.password)) && value(2n).equals(Buffer.from(x.username)), 'stored login differs');
    else need(value(5n).equals(un(x.value)), 'stored application secret differs');
    const old = before?.items.get(x.name);
    const id = item.get(1).toString('hex'), link = v.entries.get(id).get(5);
    if (!old) {
      need(item.get(3) === 1n && link[1] === 1n, 'new item revision or version');
      continue;
    }
    need(old.get(1).equals(item.get(1)), 'item ID changed');
    const previous = before.entries.get(id).get(5);
    if (editing && x === login) {
      need(item.get(3) === old.get(3) + 1n && link[1] === previous[1] + 1n, 'wrong password revision or version');
    } else {
      need(R.same(R.encode(old), R.encode(item)), 'unrelated item changed');
      if (before.root.equals(v.root)) need(R.same(R.encode(previous), R.encode(link)), 'unrelated item rewritten');
    }
  }
}
