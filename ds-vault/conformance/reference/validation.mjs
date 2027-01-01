// Structural checks required when reading stored items, sharing and control data.
// No sign-in, delivery, credential use or service execution belongs here.
import {cat, same, need, parse, bytes, num, map, shape, req, ordered, byID, deviceID, text, list, opt, within} from './primitives.mjs';

// A one-time code: [algorithm, digits, period, key].
function codeOf(raw) {
  const c = parse(raw);
  need(list(c) && c.length === 4 && within(1, 3)(c[0]) && within(6, 8)(c[1]) && within(15, 120)(c[2]) && bytes()(c[3]) && c[3].length >= 10 && c[3].length <= 128, 'one-time code');
  return c;
}

// Standard fields of cards, addresses and documents.
const hidden = /[\p{Cc}\p{Bidi_Control}\u2028\u2029]/u, plainText = s => !hidden.test(s), digits = (a, b) => s => new RegExp(`^[0-9]{${a},${b}}$`).test(s), country = s => /^[A-Z]{2}$/.test(s);
const month = s => /^[0-9]{4}-(0[1-9]|1[0-2])$/.test(s), day = s => { const m = /^([0-9]{4})-([0-9]{2})-([0-9]{2})$/.exec(s), d = m && new Date(s + 'T00:00:00Z'); return Boolean(d) && !isNaN(d) && d.toISOString().slice(0, 10) === s; };
const FIELDS = {
  6: {number: digits(8, 19), fullName: plainText, cardType: plainText, verificationNumber: digits(3, 4), pin: digits(4, 12), expiryDate: month, validFrom: month},
  7: {fullName: plainText, organization: plainText, streetAddress: s => plainText(s.replaceAll('\n', '')), postalCode: plainText, city: plainText, territory: plainText, country, tel: plainText, email: plainText},
  8: {documentType: s => ['passport', 'drivers-license', 'other'].includes(s), documentNumber: plainText, identificationNumber: plainText, fullName: plainText, birthDate: day, birthPlace: plainText, nationality: plainText, sex: plainText,
    issuingCountry: country, territory: plainText, issuingAuthority: plainText, licenseClass: plainText, issueDate: day, expiryDate: day},
};
function standardFields(kind, values) {
  const out = new Map(), known = FIELDS[kind] ?? {};
  for (const [state, type, label, raw] of values) {
    if (type !== 8n) continue; // itemBody checks the other types
    need(Object.hasOwn(known, label), 'standard field');
    need(state === 2n && !out.has(label), 'standard field used twice or not current');
    const s = new TextDecoder('utf-8', {fatal: true}).decode(raw);
    need(raw.length >= 1 && raw.length <= 1024 && known[label](s), 'value of a standard field');
    out.set(label, s);
  }
  return out;
}

// Passkeys. The key's own type decides how it signs.
const keyTypes = {'1.2.840.10045.3.1.7': 'ES256', '1.3.101.112': 'Ed25519', '1.2.840.113549.1.1.1': 'RS256',
  '2.16.840.1.101.3.4.3.17': 'ML-DSA-44', '2.16.840.1.101.3.4.3.18': 'ML-DSA-65', '2.16.840.1.101.3.4.3.19': 'ML-DSA-87'};
function tlv(x, tag) {
  need(x.length >= 2 && x[0] === tag, 'private key encoding');
  let n = x[1], at = 2;
  if (n > 127) { at += n & 127; n = x.subarray(2, at).reduce((a, v) => a * 256 + v, 0); }
  need(at + n <= x.length, 'private key encoding');
  return [x.subarray(at, at + n), x.subarray(at + n)];
}
function oid(x) {
  const parts = [Math.min(2, Math.floor(x[0] / 40))], out = [x[0] - 40 * parts[0]];
  let acc = 0;
  for (const c of x.subarray(1)) { acc = acc * 128 + (c & 127); if (c < 128) { out.push(acc); acc = 0; } }
  return [...parts, ...out].join('.');
}
function keyType(pkcs8) {
  const [inner, after] = tlv(pkcs8, 0x30), [, rest] = tlv(inner, 2), [algorithm] = tlv(rest, 0x30), [id, parameters] = tlv(algorithm, 6);
  need(after.length === 0, 'private key encoding');
  const type = keyTypes[oid(id) === '1.2.840.10045.2.1' ? oid(tlv(parameters, 6)[0]) : oid(id)];
  need(type, 'passkey type');
  return type;
}
const hostName = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
function passkeyBody(item) {
  const p = shape(item.get(8), {1: req(v => bytes()(v) && v.length >= 16 && v.length <= 1023), 2: req(text), 3: req(v => bytes()(v) && v.length >= 1 && v.length <= 64),
    4: req(bytes()), 5: req(text), 6: req(text), 7: opt(bytes(64)),
    8: opt(v => bytes()(v) && v.length >= 1 && v.length <= 1024), 9: opt(v => bytes()(v) && v.length <= 32768), 10: opt(v => v === true)}, 'passkey');
  need(hostName.test(p.get(2)), 'passkey site');
  need(item.get(4).length === 1 && item.get(4)[0] === p.get(2), 'passkey destination');
  keyType(p.get(4));
  return p;
}

// The sharing box: who this person shares with, and what.
const kindOf = t => num(t) && (t >= 1n && t <= 7n || t >= 64n), address = t => text(t) && t.length > 0;
// Where the register, the stores and the mirrors are.
function placesOf(control) {
  const xs = control.get(10) ?? [];
  for (const x of xs) shape(x, {1: req(bytes(32)), 2: req(within(1, 3)), 3: req(kindOf), 4: req(address)}, 'place');
  return ordered(xs, byID, 'places');
}
const dropOK = n => x => list(x) && x.length === n && kindOf(x[0]) && address(x[1]) && x.slice(2).every(bytes(32));
function sharingBody(x) {
  const s = shape(x, {1: opt(map), 2: req(list), 3: req(list), 4: req(list), 5: req(list), 6: req(list)}, 'sharing'), id = req(bytes(32)), n = req(num);
  if (s.has(1)) shape(s.get(1), {1: id, 2: req(bytes(96)), 3: n}, 'identity');
  for (const p of ordered(s.get(2), byID, 'people')) {
    shape(p, {1: id, 2: req(text), 3: req(bytes(2592)), 4: req(bytes(1600)), 5: n, 6: req(within(1, 3)), 7: opt(dropOK(4)), 8: opt(dropOK(3))}, 'person');
    need(same(deviceID(p.get(3), p.get(4)), p.get(1)), 'person ID');
  }
  for (const x of ordered(s.get(3), x => x[0], 'open cards')) need(x.length === 4 && bytes(32)(x[0]) && kindOf(x[1]) && address(x[2]) && num(x[3]), 'open card');
  for (const x of ordered(s.get(4), byID, 'sent')) shape(x, {1: id, 2: id, 3: id, 4: id, 5: n, 6: n, 7: req(within(1, 2)), 8: n}, 'sent share');
  for (const x of ordered(s.get(5), byID, 'received')) {
    shape(x, {1: id, 2: id, 3: id, 4: id, 5: n, 6: req(within(1, 3)), 7: opt(bytes(32)), 8: opt(num)}, 'received share');
    need(x.has(7) === (x.get(6) !== 3n) && x.has(8) === x.has(7), 'received item');
  }
  for (const xs of [s.get(4), s.get(5)]) need(new Set(xs.map(x => cat(x.get(2), x.get(3), x.get(4)).toString('hex'))).size === xs.length, 'share listed twice');
  for (const x of ordered(s.get(6), byID, 'vaults')) { shape(x, {1: id, 2: req(text), 3: req(list)}, 'shared vault'); placesOf(new Map([[10, x.get(3)]])); }
  return s;
}

// Web requests that the host makes.
const METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'], FREE = ['accept', 'accept-language', 'content-type', 'idempotency-key', 'if-match', 'if-none-match', 'range'];
const NEVER = ['authorization', 'proxy-authorization', 'cookie', 'host', 'content-length', 'transfer-encoding', 'connection', 'upgrade', 'te', 'trailer', 'expect', 'forwarded', 'accept-encoding', 'user-agent', 'x-http-method', 'x-http-method-override', 'x-method-override'];
const token = x => text(x) && /^[a-z0-9-]+$/.test(x), never = x => NEVER.includes(x) || x.startsWith('x-forwarded-'), printable = x => text(x) && /^[\x20-\x7e]*$/.test(x);
const siteName = x => text(x) && /^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(x);
function pathOK(p) {
  need(text(p) && p.startsWith('/') && /^(?:[A-Za-z0-9._~!$&'()*+,;=:@/-]|%[0-9A-Fa-f]{2})+$/.test(p) && !p.includes('//'), 'address');
  need(!p.split('/').some(s => ['.', '..'].includes(s.split(';')[0])), 'address');
  for (const [, h] of p.matchAll(/%(..)/g)) { const c = parseInt(h, 16); need(c >= 32 && c !== 127 && !/[A-Za-z0-9._~/\\%-]/.test(String.fromCharCode(c)), 'address'); }
  return p;
}
function readURL(url) {
  const m = text(url) && url.length <= 2048 && /^https:\/\/([^/?#]+)(\/[^?#]*)(?:\?((?:[A-Za-z0-9._~!$&'()*+,;=:@/?-]|%[0-9A-Fa-f]{2})*))?$/.exec(url);
  need(m && siteName(m[1]), 'address'); return {host: m[1], path: pathOK(m[2])};
}
function requestRule(r) {
  for (const x of r.get(3)) { need(list(x) && x.length === 4 && METHODS.includes(x[0]) && siteName(x[1]) && within(1, 2)(x[3]), 'row of a rule'); pathOK(x[2]); }
  const w = r.get(4), more = r.get(5) ?? [];
  need(w[0] === 1n && w.length === 4 && text(w[1]) && token(w[2]) && (w[2] === 'authorization' || !never(w[2])) && printable(w[3]) || w[0] === 2n && w.length === 3 && text(w[1]) && text(w[2]), 'where the secret goes');
  need((!r.has(5) || more.length) && more.every((x, i) => token(x) && !never(x) && x !== w[2] && (!i || more[i - 1] < x)), 'further headers');
}
function openRequest(x) {
  const q = parse(x.get(3)); need(list(q) && q.length === 4 && ['get', 'sign', 'data-key', 'decrypt', 'login', 'call'].includes(q[0]) && bytes(32)(q[1]) && bytes()(q[2]) && bytes()(q[3]), 'open request');
  need(x.get(6) > x.get(5) && x.get(6) - x.get(5) <= 1440n, 'time of an open request');
  need(q[3].length === (q[0] === 'decrypt' ? 136 : 0), 'open request wrapped key');
  if (q[0] === 'get' || q[0] === 'login') need(q[2].length === 0, 'unexpected request context');
  if (q[0] === 'decrypt' || q[0] === 'data-key') need(q[2].length <= 1024, 'open request context');
  if (q[0] === 'call') { const c = parse(q[2]); need(list(c) && c.length === 4 && bytes()(c[3]), 'open request'); checkCall(c[0], c[1], c[2], c[3]); }
  return q;
}
function checkCall(method, url, headers, body) {
  need(METHODS.includes(method), 'method'); const u = readURL(url);
  need(list(headers) && headers.every((h, i) => list(h) && h.length === 2 && token(h[0]) && !never(h[0]) && printable(h[1]) && (!i || headers[i - 1][0] < h[0])) && headers.reduce((n, h) => n + h[0].length + h[1].length, 0) <= 4096, 'headers');
  need(body.length <= 40000 && (!['GET', 'HEAD'].includes(method) || !body.length), 'body'); return u;
}

export {plainText, codeOf, keyTypes, tlv, oid, keyType, hostName, passkeyBody, standardFields, FIELDS,
  sharingBody, placesOf, address, dropOK, requestRule, openRequest, readURL, checkCall, printable, FREE};
