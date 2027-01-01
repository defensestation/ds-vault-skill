// Reference verifier for synthetic test data. Uses Node and OpenSSL 3.5+.
import {un, cat, same, need, digest, hash, unseal, parse, bytes, num, map, shape, req, ordered, body, verify, decapsulate, argon2id, deviceID, text, list, opt, within} from './primitives.mjs';
import {address, dropOK} from './validation.mjs';
import {layouts, recoveryProfile} from './history.mjs';
import {openItem} from './items.mjs';


function unlock(x, password, secret) {
  need(x.length === 196 && same(x.subarray(0, 5), cat('VLTU', [1])) && x[6] === 1 && x[7] === 0, 'unlock header');
  const prefix = x.subarray(0, 148), salt = x.subarray(104, 136), [m, t, p] = [136, 140, 144].map(i => x.readUInt32BE(i));
  let key = secret;
  if (x[5] === 1) {
    need(m >= 65536 && t >= 3 && p >= 1 && m <= 1 << 20 && t <= 16 && p <= 16, 'Argon2 settings');
    key = cat(argon2id(password, salt, m, t, p), secret);
  } else need(x[5] === 2 && m === 0 && t === 0 && p === 0, 'unlock method');
  return unseal(key, 'unlock', salt, prefix, x.subarray(148));
}

const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
function half(printed) {
  const s = printed.toUpperCase().replace(/[\s-]/g, '').replace(/O/g, '0').replace(/[IL]/g, '1');
  need(s.length === 76, 'kit length');
  let acc = 0n;
  for (const c of s) { const v = ALPHABET.indexOf(c); need(v >= 0, 'kit character'); acc = acc * 32n + BigInt(v); }
  need((acc & 15n) === 0n, 'kit padding');
  const x = Buffer.from((acc >> 4n).toString(16).padStart(94, '0'), 'hex');
  need(same(hash('kit', x.subarray(0, 43)).subarray(0, 4), x.subarray(43)), 'kit check');
  need(x[0] === 1 && [1, 2].includes(x[1]) && [1, 2].includes(x[2]), 'kit header');
  return {target: x[1], number: x[2], id: x.subarray(3, 11), share: x.subarray(11, 43)};
}
function joinKit(target, a, b) {
  const [x, y] = [half(a), half(b)];
  need(x.target === y.target && x.number !== y.number && same(x.id, y.id), 'kit halves do not match');
  need(x.target === target, 'another kind of kit');
  return Buffer.from(x.share.map((v, i) => v ^ y.share[i]));
}
// A lock kit doesn't name its locker. Opening a key slot proves the match.
function lockerFor(secret, vault, cover) {
  const found = cover.get(3).filter(l => {
    const slot = l.get(4);
    if (!slot) return false;
    try { unseal(secret, 'slot', slot.subarray(0, 32), cat(vault, l.get(1)), slot.subarray(32)); return true; } catch { return false; }
  });
  need(found.length === 1, 'opens no locker here');
  return found[0].get(2);
}

function envelope(message, extraParts) {
  const x = parse(message);
  need(list(x) && x.length === 4 + extraParts && x.every(bytes()), 'message');
  need(x[1].length === 1600 && x[2].length === 48, 'message sizes');
  return x;
}
// The checker rebuilds the signed CBOR array from its three parts.
const cborBytes = x => cat(x.length < 24 ? [0x40 | x.length] : x.length < 256 ? [0x58, x.length] : [0x59, x.length >> 8, x.length & 255], x);
const signedParts = (a, b, c) => cat([0x83], cborBytes(a), cborBytes(b), cborBytes(c));

function receive(d, now, message = un(d.message)) {
  const [statement, kem, sealed, signature, box] = envelope(message, 1);
  verify(un(d.senderKey), 'delivery', signedParts(statement, kem, sealed), signature);
  const s = shape(parse(statement), {1: req(bytes(32)), 2: req(bytes(32)), 3: req(bytes(48)), 4: req(bytes(32)), 5: req(num), 6: req(bytes(48)), 7: req(num), 8: req(num)}, 'delivery');
  need(same(s.get(3), hash('recipient', un(d.recipientKey))), 'recipient');
  need(now < s.get(8), 'expired');
  const data = unseal(decapsulate(un(d.recipientSeed), kem), 'delivery', kem, statement, sealed);
  need(same(digest(box), s.get(6)), 'item digest');
  return openItem({data}, s.get(1), s.get(4), s.get(5), box);
}
// checkedID is the ID that this person scanned from the other one's screen.
function readCard(raw, checkedID) {
  const x = parse(raw);
  need(list(x) && x.length === 2 && x.every(bytes()), 'card');
  const c = shape(parse(x[0]), {1: req(address), 2: req(bytes(2592)), 3: req(bytes(1600)), 4: opt(dropOK(4))}, 'card');
  need(same(deviceID(c.get(2), c.get(3)), checkedID), 'another person');
  verify(c.get(2), 'card', x[0], x[1]);
  return c;
}
// me: id, kemKey, kemSeed. sharing is the opened sharing box. now is in seconds.
function readLetter(parcel, me, sharing, now) {
  const h = parcel.subarray(0, 8), kem = parcel.subarray(8, 1608);
  need([32768, 131072].includes(parcel.length) && same(h, cat('VLTL', [1, 0, 1, 0])), 'parcel');
  const x = body(unseal(decapsulate(me.kemSeed, kem), 'letter', kem, cat(h, me.id), parcel.subarray(1608)));
  need(list(x) && x.length === 3 && x.every(bytes()), 'letter');
  const s = shape(parse(x[0]), {1: req(bytes(32)), 2: req(bytes(32)), 3: req(bytes(32)), 4: req(num), 5: req(num), 6: req(within(1, 3)), 7: opt(bytes(32)), 8: opt(text), 9: opt(bytes(48))}, 'letter');
  need(same(s.get(2), me.id), 'letter for another person');
  need(now < s.get(5) && s.get(5) <= now + 30n * 86400n, 'letter time');
  const from = sharing.get(2).find(p => same(p.get(1), s.get(1)));
  need(from && from.get(6) === 1n, 'unknown sender');
  verify(from.get(3), 'letter', x[0], x[1]);
  const kind = s.get(6);
  need(s.has(7) === (kind < 3n) && s.has(8) === (kind === 1n) && s.has(9) === (kind === 1n) && x[2].length > 0 === (kind === 1n), 'letter fields');
  const known = kind < 3n ? sharing.get(5).find(r => [[2, 1], [3, 3], [4, 7]].every(([a, b]) => same(r.get(a), s.get(b)))) : undefined;
  need(!known || s.get(4) > known.get(5), 'old letter');
  if (kind !== 1n) return {statement: s, from, known};
  need(same(digest(x[2]), s.get(9)), 'delivery digest');
  const d = parse(parse(x[2])[0]);
  need(same(d.get(1), s.get(3)) && same(d.get(2), s.get(1)) && same(d.get(4), s.get(7)) && d.get(7) === s.get(4) && d.get(8) === s.get(5), 'another delivery');
  return {statement: s, from, known, item: receive({senderKey: from.get(3).toString('base64'), recipientKey: me.kemKey.toString('base64'), recipientSeed: me.kemSeed.toString('base64')}, now, x[2])};
}
// What to do with a letter about an item. mine is the item as it is now, with its version.
function mustAsk({known, item}, mine, version) {
  if (!known || known.get(6) !== 1n) return true;
  return version !== known.get(8) || mine.get(2) !== item.get(2) || JSON.stringify(mine.get(4)) !== JSON.stringify(item.get(4));
}

function pair(d, pairingSecret) {
  const [statement, kem, sealed, signing, kemKey, signature] = envelope(un(d.message), 2);
  const s = shape(parse(statement), {1: req(bytes(32)), 2: req(bytes(32)), 3: req(bytes(32)), 4: req(num), 5: req(bytes(56))}, 'pairing');
  need(same(deviceID(signing, kemKey), un(d.sponsorID)) && same(s.get(2), un(d.sponsorID)), 'wrong sponsor');
  need(same(s.get(1), un(d.vault)) && same(s.get(3), un(d.deviceID)), 'pairing for another device');
  verify(signing, 'pairing', signedParts(statement, kem, sealed), signature);
  return unseal(cat(decapsulate(un(d.deviceSeed), kem), pairingSecret), 'pairing', kem, statement, sealed);
}

// Family and Business trustee recovery.
function readDealing(raw) {
  const d = shape(parse(raw), {1: req(bytes(32)), 2: req(bytes(32)), 3: req(bytes(48)), 4: req(list), 5: req(list), 6: req(num), 7: req(num)}, 'dealing');
  const layout = layouts.get(d.get(4).length);
  need(layout && d.get(4).every(bytes(32)) && ordered(d.get(4), x => x, 'trusted people') && d.get(5).length === layout.excluded.length && d.get(5).every(bytes(48)), 'dealing lists');
  need(d.get(6) >= 24n && d.get(6) <= 720n, 'waiting period');
  return Object.assign(d, {digest: hash('dealing', raw)});
}
function heldParts(d, number, raw) {
  need(number >= 1n && number <= d.get(4).length, 'person number');
  const {excluded} = layouts.get(d.get(4).length);
  const numbers = excluded.flatMap((xs, i) => xs.includes(Number(number)) ? [] : [i + 1]);
  need(raw.length === numbers.length * 32, 'part size');
  const out = numbers.map((n, i) => [n, raw.subarray(32 * i, 32 * i + 32)]);
  for (const [n, x] of out) need(same(hash('part', cat(d.get(2), [n], x)), d.get(5)[n - 1]), 'false part');
  return out;
}
const contacts = x => list(x) && x.length > 0 && x.every(text);
function takeShare(message, seed, senderID, me) {
  const [statement, kem, sealed, signing, kemKey, signature] = parse(message);
  need(same(deviceID(signing, kemKey), senderID), 'wrong sender');
  verify(signing, 'share', signedParts(statement, kem, sealed), signature);
  const s = shape(parse(statement), {1: req(bytes()), 2: req(num)}, 'share'), d = readDealing(s.get(1));
  need(s.get(2) >= 1n && s.get(2) <= d.get(4).length && (!me || same(d.get(4)[Number(s.get(2)) - 1], me)), 'person number');
  const c = shape(parse(unseal(decapsulate(seed, kem), 'share', kem, statement, sealed)), {1: req(text), 2: req(bytes()), 3: req(bytes()), 4: req(contacts)}, 'share contents');
  return {dealing: d, parts: heldParts(d, s.get(2), c.get(2)), contents: c};
}
function takeRelease(message, device) {
  const [statement, kem, sealed, signing, kemKey, signature] = parse(message);
  const s = shape(parse(statement), {1: req(bytes()), 2: req(num), 3: req(bytes(32))}, 'release'), d = readDealing(s.get(1));
  need(same(s.get(3), device.id), 'release for another device');
  need(s.get(2) >= 1n && s.get(2) <= d.get(4).length && same(deviceID(signing, kemKey), d.get(4)[Number(s.get(2)) - 1]), 'wrong person');
  verify(signing, 'release', signedParts(statement, kem, sealed), signature);
  const c = shape(parse(unseal(decapsulate(device.seed, kem), 'release', kem, statement, sealed)), {1: req(bytes()), 2: req(bytes())}, 'release contents');
  return {dealing: d, number: s.get(2), parts: heldParts(d, s.get(2), c.get(1)), card: c.get(2)};
}
function rootFrom(...releases) {
  const d = releases[0]?.dealing;
  need(d && releases.length === layouts.get(d.get(4).length).required, 'number of releases');
  need(releases.every(r => same(d.digest, r.dealing.digest)), 'different dealings');
  need(new Set(releases.map(r => r.number)).size === releases.length, 'same person twice');
  const all = new Map(), root = Buffer.alloc(32);
  for (const r of releases) for (const [n, part] of r.parts) {
    need(!all.has(n) || same(all.get(n), part), 'inconsistent part');
    all.set(n, part);
  }
  need(all.size === d.get(5).length, 'missing part');
  for (const part of all.values()) for (let i = 0; i < 32; i++) root[i] ^= part[i];
  need(same(hash('root', cat(d.get(1), root)), d.get(3)), 'root commitment');
  return root;
}
const currentDealing = (d, record) => need(same(record.get(10), d.digest) && same(record.get(9), d.get(3)) && record.get(8)[0] === 3n &&
  same(record.get(2), d.get(1)) && recoveryProfile(record.get(8)) && same(cat(...record.get(8)[1].map(x => x[0])), cat(...d.get(4))), 'dealing was replaced');
function readNotice(message, record) {
  const [statement, signing, kemKey, signature] = parse(message);
  const s = shape(parse(statement), {1: req(bytes(32)), 2: req(bytes(48)), 3: req(bytes(32)), 4: req(num), 5: req(num)}, 'notice');
  need(record.get(8)[0] === 3n && record.get(8)[1].some(x => same(x[0], deviceID(signing, kemKey))), 'wrong person');
  need(same(s.get(1), record.get(2)) && same(s.get(2), record.get(10)), 'dealing was replaced');
  verify(signing, 'notice', statement, signature);
  return s;
}
// The rule each person's app follows before it releases a share.
const mayRelease = (d, {asked, recognised, objected}, at) => {
  need(at >= asked + d.get(6) * 60n, 'still waiting');
  need(recognised, 'owner not recognised');
  need(!objected, 'someone objected');
};

export {readCard, readLetter, mustAsk, unlock, ALPHABET, half, joinKit, lockerFor, envelope, cborBytes, signedParts, receive, pair, readDealing, heldParts, contacts, takeShare, takeRelease, rootFrom, currentDealing, readNotice, mayRelease};
