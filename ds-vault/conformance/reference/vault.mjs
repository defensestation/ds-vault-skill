// Reference verifier for synthetic test data. Uses Node and OpenSSL 3.5+.
import {un, cat, u64, same, zero, need, digest, hash, kdf, unseal, parse, bytes, num, link, map, shape, req, ordered, byID, KIND, openBox, every, encode, listed, deviceID, text, list, opt, within, sizeOK, header} from './primitives.mjs';
import {recordOf, readersOf, follow, readLog, openSlotOf} from './history.mjs';
import {openItem, noPasskey, checkFiles} from './items.mjs';
import {sharingBody, placesOf, requestRule, openRequest} from './validation.mjs';

// The list that this device saw last and the one now. record is the one now.
function checkPlaces(before, after, record) {
  const now = placesOf(after), used = [record.get(5), ...record.get(14)[1]];
  for (const x of placesOf(before)) {
    const y = now.find(y => same(y.get(1), x.get(1)));
    if (y) need(same(encode(x), encode(y)), 'place has moved');
    else need(!listed(used, x.get(1)), 'place in use was dropped');
  }
}

// Preserve the original name-based reads for unique names. Never choose a
// credential by insertion order. Iteration includes every accessible item.
class Items {
  #names = new Map();
  #ids = new Map();

  add(locker, name, item) {
    const id = item.get(1).toString('hex');
    need(!this.#ids.has(id), 'duplicate item ID');
    const row = {id, locker: locker.toString('hex'), name, item};
    this.#ids.set(id, row);
    if (!this.#names.has(name)) this.#names.set(name, []);
    this.#names.get(name).push(row);
  }

  get size() { return this.#ids.size; }
  has(name) { return this.#names.has(name); }
  byId(id) { return this.#ids.get(id); }
  named(name) { return [...(this.#names.get(name) ?? [])]; }
  get(name) {
    const rows = this.#names.get(name);
    need(!rows || rows.length === 1, 'ambiguous item name, use the item ID');
    return rows?.[0].item;
  }
  *entries() { for (const {name, item} of this.#ids.values()) yield [name, item]; }
  *values() { for (const row of this.#ids.values()) yield row.item; }
  *keys() { for (const row of this.#ids.values()) yield row.name; }
  [Symbol.iterator]() { return this.entries(); }
}

// Shared by the standalone cover operation and a full vault read.
export function checkCover(c, version) {
  shape(c, {1: req(num), 2: opt(bytes(48)), 3: req(list), 4: req(link), 5: req(link),
    6: req(list), 7: req(num), 8: opt(link)}, 'cover');
  need(version > 0n && c.get(1) === version && c.has(2) === (version > 1n), 'cover sequence');
  for (const l of c.get(3)) {
    shape(l, {1: req(bytes(32)), 2: req(text), 3: req(link), 4: opt(bytes(80)), 5: opt(x => x === true)}, 'locker');
    need(!l.has(5) || l.has(4), 'exposed locker without a key slot');
  }
  ordered(c.get(3), byID, 'lockers');
  for (const x of c.get(6)) {
    need(list(x) && x.length === 3 && bytes(32)(x[0]) && num(x[1]) && x[1] > 0n && bytes(48)(x[2]), 'activity head');
  }
  ordered(c.get(6), x => x[0], 'activity');
  return c;
}

export function checkFolders(folders) {
  for (const f of folders) {
    shape(f, {1: req(bytes(32)), 2: opt(bytes(32)), 3: req(text), 4: req(every(bytes(32)))}, 'folder');
    ordered(f.get(4), x => x, 'folder items');
  }
  const parent = new Map(ordered(folders, byID, 'folders').map(x => [x.get(1).toString('hex'), x.get(2)?.toString('hex')]));
  const done = new Set();
  for (const start of parent.keys()) {
    const path = new Set();
    for (let id = start; id && !done.has(id); id = parent.get(id)) {
      need(parent.has(id) && !path.has(id), 'folder tree');
      path.add(id);
    }
    for (const id of path) done.add(id);
  }
}

export function checkApprovalNumbers(control) {
  const seen = new Set();
  for (const field of [5, 6]) {
    let last = -1n;
    for (const row of control.get(field)) {
      const number = row.get(1);
      need(number > last && number < control.get(9) && !seen.has(number), 'approval number');
      seen.add(number);
      last = number;
    }
  }
}

// The last accepted tip can be unchanged or followed only by administrative
// entries. Recover its already-verified head along the digest chain when the
// caller retained just the record. Never substitute an unrelated newer head.
function retainedHead(at, root, vault, fetch) {
  let d = at.digest;
  for (let n = at.number; n > 0n; n--) {
    const {entry, previous} = openSlotOf(0, root, vault, n, fetch(d));
    if (entry.has(3)) return entry.get(3);
    d = previous;
  }
  throw new Error('missing accepted head');
}

function bookEntry(e) {
  return shape(e, {1: req(bytes(32)), 2: req(text), 3: req(within(1, 8)), 4: req(every(text)), 5: req(link)}, 'entry');
}

export function checkTrash(control, cover) {
  const lockers = new Map(cover.get(3).map(l => [l.get(1).toString('hex'), l.has(4)]));
  const retired = new Set(control.get(7).map(x => x.toString('hex')));
  for (const x of control.get(8)) {
    const e = bookEntry(x.get(3)), locker = x.get(2).toString('hex');
    need(same(e.get(1), x.get(1)) && retired.has(x.get(1).toString('hex')), 'trash identity');
    need(lockers.has(locker), 'unknown trash locker');
    if (lockers.get(locker)) need(e.get(2) === '' && !e.get(4).length, 'private trash metadata');
  }
  return retired;
}

// Give at if the history was already followed, for example over a change of root.
function readVault({root, vault, accepted, tip, store, extra, recovery = false, at = follow({root, vault, accepted, tip, store})}) {
  const r = recordOf(at.raw), key = label => kdf(root, label, vault, 32);
  need(same(hash('root', cat(vault, root)), r.get(9)) && same(r.get(2), vault), 'root commitment');
  const fetch = d => { const x = store[d.toString('hex')]; need(x, 'missing box'); const y = un(x); need(same(digest(y), d), 'digest'); return y; };
  const h = parse(at.head ?? retainedHead(at, root, vault, fetch));
  need(same(h.get(1), vault) && h.get(2) === r.get(3) && same(h.get(3), r.get(4)), 'head differs from record');
  const c = checkCover(openBox(KIND.cover, key('cover'), vault, zero(32), r.get(3), fetch(r.get(4))), r.get(3));
  need(c.has(2) === h.has(4) && (!c.has(2) || same(c.get(2), h.get(4))), 'previous cover');
  const k = shape(openBox(KIND.control, key('control'), vault, zero(32), c.get(4)[1], fetch(c.get(4)[0])),
    {1: req(list), 2: req(list), 3: req(list), 4: req(list), 5: req(list), 6: req(list), 7: req(list), 8: req(list), 9: req(num), 10: opt(list), 11: opt(list), 12: opt(list), 13: opt(list), 14: opt(list)}, 'control');
  const devices = ordered(k.get(1), byID, 'devices').map(d => shape(d, {1: req(bytes(32)), 2: req(text), 3: req(bytes(2592)), 4: req(bytes(1600)), 5: req(num), 6: opt(x => list(x) && x.length === 2 && bytes(32)(x[0]) && text(x[1]))}, 'device'));
  for (const d of devices) need(same(deviceID(d.get(3), d.get(4)), d.get(1)), 'device ID');
  const find = id => devices.find(d => same(d.get(1), id));
  for (const id of r.get(12)) need(find(id), 'writer is not in the control box');
  for (const id of readersOf(r)) need(find(id), 'reader is not in the control box');
  const id = req(bytes(32)), n = req(num), d48 = req(bytes(48));
  for (const x of k.get(3)) shape(x, {1: id, 2: req(text), 3: d48, 4: req(within(1, 5)), 5: n}, 'application');
  for (const x of k.get(4)) shape(x, {1: id, 2: id, 3: id, 4: req(x => within(1, 6)(x) || x === 12n || x === 13n), 5: n, 6: opt(num), 7: n, 8: n, 9: n, 10: opt(x => x === true)}, 'standing permission');
  for (const x of k.get(5)) shape(x, {1: n, 2: id, 3: id, 4: id, 5: req(within(1, 13)), 6: d48, 7: n, 8: n, 9: n, 10: n}, 'approval');
  for (const x of k.get(6)) shape(x, {1: n, 2: id, 3: id, 4: req(within(1, 13)), 5: d48, 6: n, 7: req(within(1, 4))}, 'receipt');
  checkApprovalNumbers(k);
  for (const x of k.get(8)) shape(x, {1: id, 2: id, 3: req(map), 4: n}, 'trash');
  for (const key of [3, 4, 8]) ordered(k.get(key), byID, 'control lists');
  for (const key of [2, 7]) { need(k.get(key).every(bytes(32)), 'control lists'); ordered(k.get(key), x => x, 'control lists'); }

  const retired = checkTrash(k, c);
  placesOf(k);
  for (const x of ordered(k.get(11) ?? [], byID, 'rotations')) shape(x, {1: id, 2: req(text), 3: req(x => num(x) && x > 0n), 4: n}, 'rotation');
  const pair = x => bytes(32)(x.get(1)) && bytes(32)(x.get(2)) && cat(x.get(1), x.get(2));
  for (const x of ordered(k.get(12) ?? [], pair, 'temporary logins')) shape(x, {1: id, 2: id, 3: req(x => text(x) && x), 4: req(within(1, 1440)), 5: n, 6: req(within(1, 2))}, 'temporary login');
  for (const x of ordered(k.get(13) ?? [], pair, 'rules for requests')) requestRule(shape(x, {1: id, 2: id, 3: req(x => list(x) && x.length >= 1 && x.length <= 64), 4: req(list), 5: opt(list)}, 'rule for requests'));
  for (const x of ordered(k.get(14) ?? [], byID, 'open requests')) openRequest(shape(x, {1: id, 2: id, 3: req(x => bytes()(x) && x.length <= 8192), 4: req(x => text(x) && [...x].length <= 200), 5: n, 6: n}, 'open request'));
  const sharing = c.has(8) ? sharingBody(openBox(KIND.sharing, key('sharing'), vault, zero(32), c.get(8)[1], fetch(c.get(8)[0]))) : undefined;

  const f = shape(openBox(KIND.folders, key('folders'), vault, zero(32), c.get(5)[1], fetch(c.get(5)[0])), {1: req(list)}, 'folders').get(1);
  checkFolders(f);

  for (const [id, number, d] of c.get(6)) {
    need(find(id), 'activity device');
    readLog(key('activity'), vault, id, find(id).get(3), number, d, fetch);
  }

  const items = new Items(), entries = new Map(), closed = [];
  // The old cover and control box determine what recovery must check.
  const trash = new Map();
  if (recovery) for (const row of k.get(8)) {
    const locker = row.get(2).toString('hex');
    if (!trash.has(locker)) trash.set(locker, []);
    trash.get(locker).push(row.get(3));
  }
  const checkOpaque = (kind, [d]) => {
    const x = fetch(d);
    need(sizeOK(kind, x.length) && same(x.subarray(0, 8), header(kind)), 'closed locker box');
  };
  for (const l of c.get(3)) {
    const id = l.get(1);
    const deleted = trash.get(id.toString('hex')) ?? [];
    let lk = kdf(root, 'locker', cat(vault, id), 32);
    if (l.has(4)) {
      const secret = typeof extra === 'function' ? extra(id) : extra; // a function if several lockers have one
      if (!secret) {
        if (recovery) {
          checkOpaque(KIND.book, l.get(3));
          for (const e of deleted) checkOpaque(KIND.item, e.get(5));
        }
        closed.push(l.get(2));
        continue;
      }
      const slot = l.get(4);
      lk = unseal(secret, 'slot', slot.subarray(0, 32), cat(vault, id), slot.subarray(32));
    }
    const b = shape(openBox(KIND.book, kdf(lk, 'book', cat(vault, id), 32), vault, id, l.get(3)[1], fetch(l.get(3)[0])), {1: req(bytes(32)), 2: req(list)}, 'book');
    need(same(b.get(1), id), 'book locker');
    const readEntry = (e, inTrash) => {
      const [d, version] = e.get(5);
      const wrap = kdf(lk, 'wrap', cat(vault, id, e.get(1), u64(version)), 32);
      const it = openItem({wrap}, vault, e.get(1), version, fetch(d));
      const hidden = inTrash && l.has(4);
      need(it.get(2) === e.get(3) && (hidden || JSON.stringify(it.get(4)) === JSON.stringify(e.get(4))), 'item differs from its entry');
      if (recovery) checkFiles(it, vault, store);
      return it;
    };
    for (const e of deleted) readEntry(e, true);
    for (const e of ordered(b.get(2), byID, 'entries')) {
      bookEntry(e);
      need(!retired.has(e.get(1).toString('hex')), 'active item has a retired ID');
      const it = readEntry(e, false);
      items.add(id, e.get(2), it);
      entries.set(e.get(1).toString('hex'), e);
    }
  }
  for (const x of k.get(4)) noPasskey(x.get(3), items);
  for (const x of k.get(5)) noPasskey(x.get(4), items);
  return {items, entries, closed, vault, record: r, cover: c, control: k, sharing};
}

// Inventory still verifies the complete contents of each accessible locker.
function readInventory(input) {
  const at = follow(input);
  const {entries, closed} = readVault({...input, at, root: at.root});
  const items = Array.from(entries.values(), e => ({
    id: e.get(1), kind: e.get(3), version: e.get(5)[1], digest: e.get(5)[0]
  }));
  return {number: at.number, recordDigest: hash('record', at.raw), items, closed};
}

export {placesOf, checkPlaces, readVault, readInventory};
