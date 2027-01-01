// Reference verifier for synthetic test data. Uses Node and OpenSSL 3.5+.
import {createHash, createHmac, createPublicKey} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {cat, u32, u64, same, need, digest, bytes, tmp, ssl, der, verify, encode} from './primitives.mjs';
import {codeOf, keyType, passkeyBody, plainText} from './validation.mjs';

// A one-time code: [algorithm, digits, period, key].
const codeHash = [, 'sha1', 'sha256', 'sha512'];
function codeAt(raw, seconds) {
  const [algorithm, digits, period, key] = codeOf(raw), x = createHmac(codeHash[algorithm], key).update(u64(BigInt(seconds) / period)).digest();
  return String((x.readUInt32BE(x[x.length - 1] & 15) & 0x7fffffff) % 10 ** Number(digits)).padStart(Number(digits), '0');
}

function passkeyEdit(before, after) {
  const [p, q] = [before, after].map(passkeyBody);
  need(same(before.get(1), after.get(1)) && [1, 2, 3, 4, 7, 8, 10].every(k => p.has(k) === q.has(k) && (!p.has(k) || same(encode(p.get(k)), encode(q.get(k))))), 'passkey changed');
  return after;
}
// The key holder builds everything that is signed. It takes no ready-made bytes.
function signInMessage(p, {site, origin, challenge, approved, verified, saved, small}) {
  const u = new URL(origin);
  need(u.protocol === 'https:' && u.origin === origin, 'origin is not https');
  need(site === p.get(2) && (u.hostname === site || u.hostname.endsWith('.' + site)), 'another site');
  need(approved, 'nobody approved');
  const client = Buffer.from(`{"type":"webauthn.get","challenge":"${challenge.toString('base64url')}","origin":"${origin}","crossOrigin":false}`);
  const sha = x => createHash('sha256').update(x).digest();
  const data = cat(sha(site), [1 | 8 | (verified ? 4 : 0) | (saved ? 16 : 0) | (small ? 128 : 0)], u32(0), small ? cat([0xa1], encode('credBlob'), encode(Buffer.from(p.get(8) ?? []))) : []);
  return {client, data, message: cat(data, sha(client))};
}
// A payment has its own type of message, so no website accepts it as a sign-in.
const paymentText = s => typeof s === 'string' && [...s].length >= 1 && [...s].length <= 256 && plainText(s) && s.isWellFormed();
const webOrigin = s => { try { const u = new URL(s); return u.protocol === 'https:' && u.origin === s; } catch { return false; } };
function paymentMessage(p, {site, origin, challenge, payeeName, payeeOrigin, currency, value, account, details, approved, verified}) {
  need(p.get(10) === true, 'may not confirm payments');
  need(site === p.get(2), 'another site');
  need(webOrigin(origin), 'origin is not https');
  need(approved && verified, 'nobody approved');
  need((payeeName !== undefined || payeeOrigin !== undefined) && (payeeName === undefined || paymentText(payeeName)) && (payeeOrigin === undefined || webOrigin(payeeOrigin)), 'payee');
  need(/^[A-Z]{3}$/.test(currency) && /^[0-9]{1,12}(\.[0-9]{1,8})?$/.test(value), 'amount');
  need(paymentText(account) && (details === undefined || paymentText(details)), 'account');
  const payment = {rpId: site, topOrigin: origin, payeeName, payeeOrigin, total: {currency, value}, instrument: {displayName: account, details, icon: ''}};
  const client = Buffer.from(JSON.stringify({type: 'payment.get', challenge: challenge.toString('base64url'), origin, crossOrigin: false, payment}));
  const sha = x => createHash('sha256').update(x).digest(), data = cat(sha(site), [1 | 4 | 8 | 16], u32(0));
  return {client, data, message: cat(data, sha(client))};
}
// The public key of a passkey as websites receive it.
function publicKeyOf(p) {
  const type = keyType(p.get(4)), pub = tmp();
  ssl('pkey', '-inform', 'DER', '-in', tmp(p.get(4)), '-pubout', '-outform', 'DER', '-out', pub);
  const spki = readFileSync(pub), size = {'ML-DSA-44': 1312, 'ML-DSA-65': 1952, 'ML-DSA-87': 2592}[type];
  if (type === 'ES256') return cat([0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21], encode(spki.subarray(-64, -32)), [0x22], encode(spki.subarray(-32)));
  if (type === 'Ed25519') return cat([0xa4, 1, 1, 3, 0x27, 0x20, 6, 0x21], encode(spki.subarray(-32)));
  if (size) return cat([0xa3, 1, 7, 3, 0x38, {'ML-DSA-44': 47, 'ML-DSA-65': 48, 'ML-DSA-87': 49}[type], 0x20], encode(spki.subarray(-size)));
  const k = createPublicKey({key: spki, format: 'der', type: 'spki'}).export({format: 'jwk'}), part = x => encode(Buffer.from(x, 'base64url'));
  return cat([0xa4, 1, 3, 3, 0x39, 1, 0, 0x20], part(k.n), [0x21], part(k.e));
}
// stored is undefined if the website sent no small data.
function newPasskeyMessage(p, {site, origin, challenge, approved, verified, saved, stored}) {
  const u = new URL(origin);
  need(u.protocol === 'https:' && u.origin === origin, 'origin is not https');
  need(site === p.get(2) && (u.hostname === site || u.hostname.endsWith('.' + site)), 'another site');
  need(approved, 'nobody approved');
  const id = p.get(1), sha = x => createHash('sha256').update(x).digest(), flags = 1 | 8 | 64 | (verified ? 4 : 0) | (saved ? 16 : 0) | (stored === undefined ? 0 : 128);
  const data = cat(sha(site), [flags], u32(0), Buffer.alloc(16), [id.length >> 8, id.length & 255], id, publicKeyOf(p), stored === undefined ? [] : cat([0xa1], encode('credBlob'), encode(stored)));
  return {client: Buffer.from(`{"type":"webauthn.create","challenge":"${challenge.toString('base64url')}","origin":"${origin}","crossOrigin":false}`), data,
    attestation: cat([0xa3], encode('fmt'), encode('none'), encode('attStmt'), [0xa0], encode('authData'), encode(data))};
}
function verifySignIn(p, message, signature) {
  const type = keyType(p.get(4)), pub = tmp();
  ssl('pkey', '-inform', 'DER', '-in', tmp(p.get(4)), '-pubout', '-out', pub);
  try { ssl('pkeyutl', '-verify', '-pubin', '-inkey', pub, '-rawin', ...(type === 'ES256' ? ['-digest', 'sha256'] : []), '-in', tmp(message), '-sigfile', tmp(signature)); }
  catch { throw new Error('signature'); }
  return type;
}
const prf = (p, verified, input) => createHmac('sha256', p.get(7).subarray(...(verified ? [0, 32] : [32, 64])))
  .update(createHash('sha256').update(cat('WebAuthn PRF', [0], input)).digest()).digest();

export {codeAt, passkeyEdit, signInMessage, paymentMessage, newPasskeyMessage, publicKeyOf, verifySignIn, prf};
