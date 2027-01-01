// Reference verifier for synthetic test data. Uses Node and OpenSSL 3.5+.
import {un, same, need, digest, unseal, bytes, num, map, shape, req, ordered, KIND, header, context, sizeOK, body, openRaw, every, text, list, opt, within} from './primitives.mjs';
import {codeOf, standardFields, keyType, passkeyBody} from './validation.mjs';

function openItem(keys, vault, object, version, x) {
  need(sizeOK(KIND.item, x.length), 'size');
  need(same(x.subarray(0, 8), header(KIND.item)), 'header');
  const salt = x.subarray(8, 40), ctx = context(KIND.item, vault, object, version);
  const data = keys.data ?? unseal(keys.wrap, 'data', salt, ctx, x.subarray(40, 88));
  const v = itemBody(body(unseal(data, 'box', salt, ctx, x.subarray(88))));
  need(same(v.get(1), object), 'item ID');
  return v;
}

const valueOK = v => list(v) && v.length === 4 && within(1, 3)(v[0]) && within(1, 8)(v[1]) && text(v[2]) && bytes()(v[3]);

function itemBody(x) {
  const v = shape(x, {1: req(bytes(32)), 2: req(num), 3: req(num), 4: req(every(text)), 5: opt(every(valueOK)), 6: opt(map), 7: req(num), 8: opt(map), 9: opt(v => list(v) && v.length > 0)}, 'item');
  const kind = v.get(2), field = kind === 3n ? 6 : kind === 5n ? 8 : 5;
  need(kind >= 1n && kind <= 8n && [5, 6, 8].every(k => v.has(k) === (k === field)), 'item contents');
  for (const x of v.get(5) ?? []) {
    if (x[1] === 3n) codeOf(x[3]);
    if (x[1] === 6n || x[1] === 7n) need(kind === 2n, 'key in another kind of item');
    if (x[1] === 6n) keyType(x[3]);
    if (x[1] === 7n) need(x[3].length === 32, 'wrapping key size');
  }
  standardFields(kind, v.get(5) ?? []);
  if (field === 8) passkeyBody(v);
  for (const f of ordered(v.get(9) ?? [], x => x[0], 'files')) fileEntry(f);
  return v;
}

// Files. The size alone decides how many pieces there are and how big.
const ROOM = 1048576 - 60, LIMIT = 100000000;
function pieceCount(size) {
  const n = Math.max(1, Math.ceil(size / ROOM));
  let step = 1;
  while (step * 8 <= n) step *= 2;
  return Math.ceil(n / step) * step;
}
function fileEntry(f) {
  need(list(f) && f.length === 5 && bytes(32)(f[0]) && text(f[1]) && num(f[2]) && bytes(32)(f[3]) && list(f[4]) && f[4].every(bytes(48)), 'file entry');
  need(Buffer.byteLength(f[1]) >= 1 && Buffer.byteLength(f[1]) <= 255 && !/[\/\\\p{Cc}\p{Bidi_Control}]/u.test(f[1]) && f[1] !== '.' && f[1] !== '..', 'file name');
  need(f[2] <= LIMIT, 'file size');
  need(f[4].length === pieceCount(Number(f[2])), 'piece count');
}
function* pieces([id, , size, key, digests], vault, store) {
  const length = Number(size);
  for (const [i, d] of digests.entries()) {
    const x = store[d.toString('hex')] && un(store[d.toString('hex')]);
    need(x, 'missing box');
    need(same(digest(x), d), 'digest');
    const want = Math.max(0, Math.min(ROOM, length - i * ROOM));
    need(x.length === (digests.length > 1 ? 1048576 : [16384, 65536, 262144, 1048576].find(s => want + 60 <= s)), 'piece size');
    const part = openRaw(KIND.piece, key, vault, id, i + 1, x);
    need(part.length === want, 'piece length');
    yield part;
  }
}
function readFile(file, vault, store) {
  return Buffer.concat([...pieces(file, vault, store)]);
}
export function checkFiles(item, vault, store) {
  for (const file of item.get(9) ?? []) {
    for (const part of pieces(file, vault, store)) part.fill(0);
  }
}

const noPasskey = (id, items) => { for (const x of items.values()) need(x.get(2) !== 5n || !same(x.get(1), id), 'application may not use a passkey'); };

export {openItem, itemBody, ROOM, LIMIT, pieceCount, fileEntry, readFile, noPasskey};
