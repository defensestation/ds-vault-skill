// Reference verifier for synthetic test data. Uses Node and OpenSSL 3.5+.
import {cat, u64, same, zero, need, digest, hash, kdf, unseal, parse, context, decapsulate, encode} from './primitives.mjs';
import {checkCall, printable, FREE} from './validation.mjs';

// Connecting a service (services.md).
const serviceHeader = kind => cat('VLTC', [1, kind, 1, 0]);
const connection = code => { const id = hash('connect', code).subarray(0, 16); return {id, key: kdf(code, 'connect', id, 32)}; };
const measurementOf = (id, program = zero(48)) => hash('service', cat(id, program));
// The service's side: its own KEM seed opens the welcome.
function serviceKeys(c, seed, hello, welcome) {
  need(hello.length === 1656 && welcome.length === 1656 && same(hello.subarray(0, 24), cat(serviceHeader(5), c.id)) && same(welcome.subarray(0, 24), cat(serviceHeader(6), c.id)), 'welcome');
  const both = kdf(cat(c.key, decapsulate(seed, welcome.subarray(56))), 'service', digest(cat(hello, welcome)), 64);
  return {toHost: both.subarray(0, 32), toService: both.subarray(32)};
}
function openFrame(c, key, kind, count, x) {
  const prefix = cat(serviceHeader(kind), c.id, u64(count));
  need(x.length >= 1072 && x.length <= 65536 && (x.length - 48) % 1024 === 0 && same(x.subarray(0, 32), prefix), 'frame');
  const plain = unseal(key, 'frame', u64(count), prefix, x.subarray(32)), n = plain.readUInt32BE(0);
  need(plain.length === Math.ceil((4 + n) / 1024) * 1024 && plain.subarray(4 + n).every(v => v === 0), 'padding');
  return JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(plain.subarray(4, 4 + n)));
}
const keyID = key => hash('key-id', key).subarray(0, 16);
const requestDigest = (op, item, context = zero(0), wrapped = zero(0)) => hash('request', encode([op, item, context, wrapped]));
// Opens a wrapped data key with the current or a previous key of the item.
function unwrapDataKey(item, context, wrapped) {
  need(wrapped.length === 136 && same(wrapped.subarray(0, 8), cat('VLTW', [1, 0, 1, 0])) && same(wrapped.subarray(8, 40), item.get(1)) && context.length <= 1024, 'wrapped key');
  const v = item.get(5).find(v => v[1] === 7n && v[0] !== 1n && same(keyID(v[3]), wrapped.subarray(40, 56)));
  need(v, 'unknown wrapping key');
  return unseal(v[3], 'data-key', wrapped.subarray(56, 88), cat(wrapped.subarray(0, 56), hash('context', context)), wrapped.subarray(88));
}
// Temporary logins. The name says when one ends.
const loginTag = (vault, item, app) => hash('login', cat(vault, item, app)).subarray(0, 5).toString('hex');
const loginName = (tag, end, random) => { need(random.length === 5, 'random'); return `v_${tag}_${BigInt(end).toString(16).padStart(8, '0')}_${random.toString('hex')}`; };
function readLogin(name) { const m = /^v_([0-9a-f]{10})_([0-9a-f]{8})_[0-9a-f]{10}$/.exec(name); return m ? {tag: m[1], end: BigInt('0x' + m[2])} : null; }
// Which of the provider's names a host deletes now, for one item.
function overdue(names, vault, item, control, now) {
  const shut = (control.get(12) ?? []).filter(r => same(r.get(1), item) && (r.get(5) === 0n || control.get(3).find(a => same(a.get(1), r.get(2)))?.get(4) !== 3n)).map(r => loginTag(vault, item, r.get(2)));
  return names.filter(n => { const x = readLogin(n); return x && (x.end <= now || shut.includes(x.tag)); });
}
// What a host does with a request: send, ask or denied. Throws if it is invalid.
function judge(rule, item, method, url, headers, body) {
  const {host, path} = checkCall(method, url, headers, body);
  if (!item.get(4).includes(host) || headers.some(([n]) => !FREE.includes(n) && !(rule.get(5) ?? []).includes(n) || n === rule.get(4)[2])) return 'denied';
  const loose = p => p.toLowerCase().replace(/\/$/, ''), mine = rule.get(3).filter(([m, h, p, way]) => m === method && h === host && ((p.endsWith('/') ? path.startsWith(p) : path === p) || way === 2n && (loose(path) === loose(p) || p.endsWith('/') && path.toLowerCase().startsWith(p.toLowerCase()))));
  return !mine.length ? 'denied' : mine.some(r => r[3] === 2n) ? 'ask' : 'send';
}
function secretHeader(rule, item) {
  const w = rule.get(4), of = label => { const v = item.get(5).find(v => v[0] === 2n && v[2] === label); need(v, 'no such value'); return v; }, v = of(w[0] === 1n ? w[1] : w[2]), secret = v[3].toString('latin1');
  need([1n, 5n].includes(v[1]) && /^[\x21-\x7e]{8,4096}$/.test(secret), 'secret');
  if (w[0] === 1n) return {name: w[2], value: w[3] + secret, secret};
  const user = of(w[1])[3].toString('latin1'); need(printable(user) && !user.includes(':'), 'user name');
  return {name: 'authorization', value: 'Basic ' + Buffer.from(user + ':' + secret).toString('base64'), secret};
}
// Every way in which a plain copy may be written. In each one, any character may also be escaped as in JSON, HTML or an address.
const NAMED = {'&': 'amp', '<': 'lt', '>': 'gt', '"': 'quot', "'": 'apos'};
function anyway(x) {
  return [...x].map(c => {
    const n = c.charCodeAt(0), h = n.toString(16).padStart(2, '0'), ci = s => s.replace(/[a-f]/g, y => `[${y}${y.toUpperCase()}]`), lit = c.replace(/[^A-Za-z0-9]/, '\\$&');
    return `(?:${lit}|%${ci(h)}|\\\\u00${ci(h)}|&#0*${n};|&#[xX]0*${ci(h)};${/[A-Za-z0-9]/.test(c) ? '' : '|\\\\' + lit}${NAMED[c] ? `|&${NAMED[c]};` : ''})`;
  }).join('');
}
function formsOf(x) {
  const raw = Buffer.from(x), out = [x, raw.toString('hex'), raw.toString('hex').toUpperCase()];
  for (let s = 0; s < 3; s++) { const t = Buffer.concat([Buffer.alloc(s), raw]).toString('base64').slice(Math.ceil(s * 8 / 6), Math.floor((s + raw.length) * 8 / 6)); out.push(t, t.replaceAll('+', '-').replaceAll('/', '_')); }
  return out;
}
function clean(body, {secret, value}) {
  const forms = [...new Set([...formsOf(secret), ...formsOf(value)])].sort((a, b) => b.length - a.length), find = new RegExp(forms.map(anyway).join('|'), 'g'); let removed = 0;
  const out = body.toString('latin1').replace(find, () => { removed++; return '[removed]'; });
  return out.search(find) >= 0 ? null : {body: Buffer.from(out, 'latin1'), removed};
}
// Asking a person: what an approval must hold, and the save that gives it.
const ACTIONS = {get: 3n, sign: 4n, decrypt: 5n, 'data-key': 6n, login: 12n, call: 13n};
const askedDigest = x => { const q = parse(x); return q[0] === 'sign' ? digest(q[2]) : hash('request', x); };
function checkYes(control, next, ask, now, {revision, epoch}) {
  const x = (control.get(14) ?? []).find(x => same(x.get(1), ask)); need(x, 'no open request'); need(now < x.get(6), 'too late');
  const q = parse(x.get(3)), left = control.get(14).filter(y => y !== x), app = control.get(3).find(a => same(a.get(1), x.get(2))), last = next.get(5).at(-1), want = new Map(control); need(app?.get(4) === 3n, 'application');
  need(last && last.get(7) > now && last.get(7) <= now + 60n, 'end of the approval');
  const p = new Map([[1, control.get(9)], [2, ask], [3, x.get(2)], [4, q[1]], [5, ACTIONS[q[0]]], [6, askedDigest(x.get(3))], [7, last.get(7)], [8, revision], [9, app.get(5)], [10, epoch]]);
  want.set(5, [...control.get(5), p]); want.set(9, control.get(9) + 1n); left.length ? want.set(14, left) : want.delete(14);
  need(same(encode(want), encode(next)), 'another approval');
}
// One step of a change on a schedule: the item and the control box, before and after.
function checkRotation(item, after, control, next, now) {
  const r = (control.get(11) ?? []).find(x => same(x.get(1), item.get(1))); need(r, 'no rotation for this item');
  const label = r.get(2), mine = (x, state) => x.get(5).filter(v => v[2] === label && (state === undefined || v[0] === state)), rest = x => encode(x.get(5).filter(v => v[2] !== label));
  for (const k of [1, 2, 4, 9]) need(same(encode(item.get(k) ?? []), encode(after.get(k) ?? [])), 'something else changed');
  need(same(rest(item), rest(after)) && after.get(3) === item.get(3) + 1n, 'something else changed');
  const [current, ...more] = mine(item, 2n), [pending] = mine(item, 1n), old = mine(item, 3n), was = mine(after, 3n); need(current && !more.length, 'current value');
  const one = (x, v) => x.length === 1 && x[0][1] === v[1] && same(x[0][3], v[3]);
  if (!pending) {
    const p = mine(after, 1n); need(p.length === 1 && p[0][1] === current[1] && !same(p[0][3], current[3]) && one(mine(after, 2n), current) && same(encode(old), encode(was)), 'first step');
  } else {
    need(!mine(after, 1n).length && one(mine(after, 2n), pending) && was.some(v => same(v[3], current[3])), 'last step');
    if (current[1] >= 6n) need(old.every(v => was.some(w => same(w[3], v[3]))), 'an old key was dropped');
    need(next.get(11).find(x => same(x.get(1), item.get(1)))?.get(4) > now, 'next time');
  }
  // Only the revision of a permission that was valid may change.
  for (const p of next.get(4)) if (same(p.get(3), item.get(1)) && p.get(7) === after.get(3)) {
    const q = control.get(4).find(x => same(x.get(1), p.get(1)));
    need(q && q.get(7) === item.get(3) && now < q.get(5) && same(encode(new Map(q).set(7, p.get(7))), encode(p)), 'permission was widened');
  }
  need(!next.get(5).some(x => same(x.get(4), item.get(1)) && x.get(8) === after.get(3)), 'approval was renewed');
}

export {connection, measurementOf, serviceKeys, openFrame, serviceHeader, keyID, requestDigest, unwrapDataKey, checkRotation, loginTag, loginName, readLogin, overdue, judge, secretHeader, clean, askedDigest, checkYes};
