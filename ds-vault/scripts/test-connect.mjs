// Plays a dishonest browser extension against an app's side of format/connect.md.
//   node test-connect.mjs [--data format.json] -- <program> [arguments]
// Needs OpenSSL 3.5 or newer to check a passkey sign-in.
import {createCipheriv, createDecipheriv, createHash, randomBytes} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {NotBuilt, ask, b64, findData, finish, loadReader, need, options, suite, un} from './common.mjs';

const {flags, command} = options(process.argv.slice(2));
if (!command.length) { console.error('usage: node test-connect.mjs [--data format.json] -- <program> [arguments]'); process.exit(2); }
const data = findData(flags.data), f = JSON.parse(readFileSync(data, 'utf8')), R = await loadReader(data), {cat, u32, u64, kdf, hash, digest} = R;
const {test, results} = suite(), header = kind => cat('VLTC', [1, kind, 1, 0]);
const vault = R.readVault({root: un(f.root), vault: un(f.vault), store: f.store, extra: un(f.extraSecret), accepted: {tip: un(f.accepted), record: un(f.acceptedRecord)}, tip: un(f.register).subarray(8)});
const keys = [...vault.items].filter(([, i]) => i.has(8)).map(([name, i]) => ({name, p: i.get(8), id: b64(i.get(1))}));
const passkeys = keys.map(({name, p, id}) => ({id, name, credential: b64(p.get(1)), site: p.get(2), userHandle: b64(p.get(3)), privateKey: b64(p.get(4))}));
// The bank's passkey also holds website data and may confirm payments.
const SMALL = 'made-up-small-data', LARGE = 'made-up-certificate '.repeat(200), PIN = '9071', bankKey = keys.find(k => k.p.get(2) === 'bank.example'), plainKey = keys.find(k => k !== bankKey && R.keyType(k.p.get(4)) !== 'ML-DSA-65');
Object.assign(passkeys[keys.indexOf(bankKey)], {credBlob: b64(SMALL), largeBlob: b64(LARGE), payments: true});
const details = [{id: 'c1', name: 'Card', kind: 'card', destinations: [], fields: {number: '4111111111111111', fullName: 'Sam Example', verificationNumber: '123', pin: PIN, expiryDate: '2030-12'}},
  {id: 'c2', name: 'Shop card', kind: 'card', destinations: ['shop.example'], fields: {number: '4000000000000002', expiryDate: '2031-01'}}, {id: 'a1', name: 'Home', kind: 'address', destinations: [], fields: {fullName: 'Sam Example', streetAddress: '1 Main Street', city: 'Ottawa', country: 'CA'}}];
const login = (id, name, host, username, password) => ({id, name, destinations: [host], username, password});
const logins = [login('1', 'Bank', 'bank.example', 'sam', 'made-up-bank-1'), login('2', 'Bank, joint', 'bank.example', 'sam and lee', 'made-up-bank-2'),
  login('3', 'Mail', 'mail.example', 'sam', 'made-up-mail-3'), login('4', 'Bank intranet', 'staff.bank.example', 'sam', 'made-up-staff-4')];
const seed = R.encode([1n, 6n, 30n, Buffer.from('12345678901234567890')]); logins[0].code = b64(seed);
const secrets = [b64(seed), '12345678901234567890', ...logins.map(x => x.password), ...passkeys.map(x => x.privateKey), PIN + '"'];

// One session. Each step is a request, or a function that builds raw bytes.
async function talk(steps, {person = [], locked = false, wrongCode = false, failSave = false, typed = x => x} = {}) {
  const raw = randomBytes(20), nonce = randomBytes(32), mine = randomBytes(32);
  let n = BigInt('0x' + raw.toString('hex')), text = '';
  for (let i = 0; i < 32; i++) { text = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'[Number(n & 31n)] + text; n >>= 5n; }
  const code = text.match(/.{4}/g).join('-'), used = wrongCode ? randomBytes(20) : raw, id = hash('connect', wrongCode === 'key' ? raw : used).subarray(0, 16);
  const session = kdf(kdf(used, 'connect', id, 32), 'session', cat(id, mine, nonce), 64);
  const seal = (body, count, {kind = 3, key = session.subarray(0, 32), pad} = {}) => {
    const prefix = cat(header(kind), id, u64(count)), k = kdf(key, 'frame', digest(cat(u32(8), u64(count), prefix)), 44), c = createCipheriv('aes-256-gcm', k.subarray(0, 32), k.subarray(32));
    const json = Buffer.from(typeof body === 'string' ? body : JSON.stringify(body)), plain = pad ? pad(json) : cat(u32(json.length), json, Buffer.alloc((1024 - (4 + json.length) % 1024) % 1024));
    c.setAAD(prefix);
    return cat(prefix, c.update(plain), c.final(), c.getAuthTag());
  };
  const hello = cat(header(1), id, mine), messages = [hello, ...steps.map((s, i) => typeof s === 'function' ? s({seal, hello, session, id}) : seal(s, i + 1))];
  const a = await ask(command, {op: 'connect', code: typed(code), nonce: b64(nonce), now: '1111111109', locked, logins, passkeys, details, failSave, person, messages: messages.map(b64)}, {secrets});
  need(Array.isArray(a.messages) && a.messages.length === messages.length && Array.isArray(a.saved) && Array.isArray(a.asked), 'answer needs messages, saved and asked');
  const seen = a.messages.map((m, i) => {
    if (m === null) return null;
    const x = un(m);
    if (i === 0) { need(x.equals(cat(header(2), id, nonce)), 'wrong welcome'); return 'welcome'; }
    const prefix = cat(header(4), id, u64(i));
    need(x.length >= 1072 && (x.length - 48) % 1024 === 0 && x.subarray(0, 32).equals(prefix), 'an answer has the wrong size or prefix');
    const k = kdf(session.subarray(32), 'frame', digest(cat(u32(8), u64(i), prefix)), 44), d = createDecipheriv('aes-256-gcm', k.subarray(0, 32), k.subarray(32));
    d.setAAD(prefix); d.setAuthTag(x.subarray(-16));
    const plain = cat(d.update(x.subarray(32, -16)), d.final()), len = plain.readUInt32BE(0);
    need(plain.subarray(4 + len).every(v => v === 0), 'padding is not zero');
    return JSON.parse(plain.subarray(4, 4 + len).toString());
  });
  return {welcome: seen[0], answers: seen.slice(1), saved: a.saved, asked: a.asked, changed: a.changed ?? []};
}
const is = (a, want) => need(JSON.stringify(Object.entries(a ?? {}).sort()) === JSON.stringify(Object.entries(want).sort()), `answer is ${JSON.stringify(a)?.slice(0, 100)}, not ${JSON.stringify(want)}`);
const page = origin => ({origin, top: origin}), fill = (origin, more) => ({op: 'fill', ...page(origin), ...more}), bank = 'https://bank.example';
const bankLogin = {ok: true, username: 'sam', password: 'made-up-bank-1'};
const one = (name, request, want, how) => test(name, async () => is((await talk([request], how)).answers[0], want));

// ---- What must work ----
await one('status of an open app', {op: 'status'}, {ok: true, locked: false});
await one('status of a locked app', {op: 'status'}, {ok: true, locked: true}, {locked: true});
await test('login after the person approves', async () => {
  const r = await talk([fill(bank)], {person: ['1']});
  is(r.answers[0], bankLogin);
  need(r.asked.length === 1 && r.asked[0].origin === bank, 'the person must see the full address');
});
await one('the login that the person picked', fill(bank), {ok: true, username: 'sam and lee', password: 'made-up-bank-2'}, {person: ['2']});
const code = more => ({op: 'code', ...page(bank), ...more});
let codes = false;
await test('one-time code after the person approves', async () => {
  const r = await talk([code()], {person: ['1']}); if (r.answers[0]?.refused) throw new NotBuilt('one-time codes');
  codes = true; is(r.answers[0], {ok: true, code: '081804'}); need(r.asked.length === 1 && r.asked[0].origin === bank, 'the person must see the full address');
});
const oneCode = (name, q, want, how) => test(name, async () => { if (!codes) throw new NotBuilt('one-time codes'); is((await talk([q], how)).answers[0], want); });
await oneCode('one-time code that the person refuses', code(), {refused: 'denied'}, {person: [null]});
await oneCode('one-time code of a login without one', code(), {refused: 'denied'}, {person: ['2']});
await oneCode('one-time code for a host under the saved one', code(page('https://login.bank.example')), {refused: 'denied'}, {person: ['1']});
await oneCode('one-time code inside another page', code({top: 'https://evil.example'}), {refused: 'invalid'}, {person: ['1']});
await oneCode('one-time code while locked', code(), {refused: 'locked'}, {person: ['1'], locked: true});
await one('code typed in lower case with spaces', fill(bank), bankLogin, {person: ['1'], typed: x => x.toLowerCase().replaceAll('-', ' ').replaceAll('0', 'o')});
await test('save after the person approves', async () => {
  const r = await talk([{op: 'save', ...page('https://new.example'), username: 'sam', password: 'made-up-new-5'}], {person: [true]});
  is(r.answers[0], {ok: true});
  need(r.saved.length === 1 && r.saved[0].host === 'new.example' && r.saved[0].password === 'made-up-new-5', 'it was not saved');
});
const signIn = (k, more = {}) => ({op: 'passkey', ...page('https://' + k.p.get(2)), site: k.p.get(2), challenge: randomBytes(32).toString('base64url'), allow: [], verify: true, ...more});
const supported = keys.filter(k => R.keyType(k.p.get(4)) !== 'ML-DSA-65'), url = s => Buffer.from(s, 'base64url');
for (const k of supported) for (const verify of [true, false]) await test(`passkey sign-in, ${R.keyType(k.p.get(4))}, person verified: ${verify}`, async () => {
  const origin = `https://login.${k.p.get(2)}:8443`, q = signIn(k, {...page(origin), verify, allow: [k.p.get(1).toString('base64url')]}), {answers: [a]} = await talk([q], {person: [k.id]});
  need(a?.ok === true, 'refused: ' + a?.refused);
  need(url(a.credential).equals(k.p.get(1)) && url(a.userHandle).equals(k.p.get(3)), 'wrong passkey');
  const client = JSON.parse(url(a.clientData)), auth = url(a.authenticatorData);
  need(client.type === 'webauthn.get' && client.challenge === q.challenge && client.origin === origin && client.crossOrigin === false, 'wrong client data');
  need(auth.length === 37 && auth.subarray(0, 32).equals(createHash('sha256').update(q.site).digest()) && auth.readUInt32BE(33) === 0, 'wrong authenticator data');
  need((auth[32] & 1) && (auth[32] & 8) && Boolean(auth[32] & 4) === verify, 'wrong flags');
  R.verifySignIn(k.p, cat(auth, createHash('sha256').update(url(a.clientData)).digest()), url(a.signature));
});

// ---- Website data, new passkeys, payments, cards ----
const later = {}, extra = (part, name, fn) => test(name, async () => { if (later[part] === false) throw new NotBuilt(part); await fn(); });
const first = (part, a) => { later[part] = Boolean(a?.ok); if (a?.refused) throw new NotBuilt(part); };
const raw64 = s => { const x = url(s); need(x.toString('base64url') === s, 'not base64url without padding'); return x; }, sha256 = x => createHash('sha256').update(x).digest();
const cborText = s => R.encode(s), cborBytes = x => R.encode(Buffer.from(x)), DATA = 'website data with passkeys';
const signed = (p, a) => { R.verifySignIn(p, cat(url(a.authenticatorData), sha256(url(a.clientData))), url(a.signature)); return url(a.authenticatorData); };
const bankIn = more => signIn(bankKey, {allow: [bankKey.p.get(1).toString('base64url')], ...more}), yes = {person: [bankKey.id]};
await test('website reads its small data in a sign-in', async () => {
  const {answers: [a]} = await talk([bankIn({credBlob: true})], yes); first(DATA, a);
  const x = signed(bankKey.p, a); need(x[32] & 128 && x.subarray(37).equals(cat([0xa1], cborText('credBlob'), cborBytes(SMALL))), 'the small data is missing from the signed message');
});
await extra(DATA, 'no small data gives an empty answer', async () => {
  const {answers: [a]} = await talk([signIn(plainKey, {credBlob: true})], {person: [plainKey.id]}); need(a?.ok, 'refused'); need(signed(plainKey.p, a).subarray(37).equals(cat([0xa1], cborText('credBlob'), [0x40])), 'wrong extension data');
});
await extra(DATA, 'website reads its large data', async () => { const {answers: [a]} = await talk([bankIn({largeBlob: {read: true}})], yes); need(a?.ok && raw64(a.largeBlob?.blob ?? '').toString() === LARGE, 'wrong large data'); need(signed(bankKey.p, a).length === 37, 'large data is not part of the signed message'); });
await extra(DATA, 'no large data gives an empty object', async () => { const {answers: [a]} = await talk([signIn(plainKey, {largeBlob: {read: true}})], {person: [plainKey.id]}); need(a?.ok && JSON.stringify(a.largeBlob) === '{}', 'wrong answer'); });
await extra(DATA, 'website replaces its large data', async () => {
  const fresh = randomBytes(32768), r = await talk([bankIn({largeBlob: {write: fresh.toString('base64url')}}), bankIn({largeBlob: {read: true}})], {person: [bankKey.id, bankKey.id]}), [a, b] = r.answers;
  need(a?.ok && a.largeBlob?.written === true, 'not written'); signed(bankKey.p, a); need(r.changed.length === 1 && un(r.changed[0].largeBlob).equals(fresh) && un(r.changed[0].credential).equals(bankKey.p.get(1)), 'it was not saved');
  need(raw64(b.largeBlob.blob).equals(fresh), 'the next sign-in reads something else'); need(r.asked[0].stores === 32768, 'the person must see that the site stores data, and how much');
});
for (const [name, bytes, how] of [['large data that is too large', 32769, {}], ['large data when the save fails', 20, {failSave: true}]]) await extra(DATA, name, async () => {
  const r = await talk([bankIn({largeBlob: {write: randomBytes(bytes).toString('base64url')}})], {...yes, ...how}); need(r.answers[0]?.ok && r.answers[0].largeBlob?.written === false, 'the sign-in must work and say that nothing was written'); signed(bankKey.p, r.answers[0]); need(r.changed.length === 0, 'it was saved');
});
await extra(DATA, 'no website data when the person refuses', async () => { const r = await talk([bankIn({credBlob: true, largeBlob: {write: 'AAAA'}})], {person: [null]}); is(r.answers[0], {refused: 'denied'}); need(r.changed.length === 0, 'it was saved'); });
for (const [name, more] of [['reading and writing at once', {largeBlob: {read: true, write: 'AAAA'}}], ['writing without naming one passkey', {allow: [], largeBlob: {write: 'AAAA'}}], ['another website that reads the data', {...page('https://evil.example'), largeBlob: {read: true}}], ['small data asked for with a text', {credBlob: 'yes'}]])
  await extra(DATA, name, async () => { const r = await talk([bankIn(more)], yes); is(r.answers[0], {refused: 'invalid'}); need(r.asked.length === 0 && r.changed.length === 0, 'the app went on'); });

const NEW = 'new passkeys from the browser', shop = 'https://login.shop.example', make = more => ({op: 'new-passkey', ...page(shop), site: 'shop.example', challenge: randomBytes(32).toString('base64url'), userHandle: Buffer.from('user-77').toString('base64url'), userName: 'sam@shop.example', displayName: 'Sam', types: ['made-up', 'ES256', 'Ed25519'], exclude: [], verify: true, ...more});
// Reads the attestation and returns what the website learns.
function attested(q, a) {
  const c = JSON.parse(url(a.clientData)), x = raw64(a.attestation), start = cat([0xa3], cborText('fmt'), cborText('none'), cborText('attStmt'), [0xa0], cborText('authData'));
  need(c.type === 'webauthn.create' && c.challenge === q.challenge && c.origin === q.origin && c.crossOrigin === false, 'wrong client data'); need(x.subarray(0, start.length).equals(start), 'the attestation must be "none"');
  const n = x[start.length] === 0x58 ? 2 : 3, d = x.subarray(start.length + n); need(x.subarray(start.length).equals(cborBytes(d)), 'wrong length'); need(d.subarray(0, 32).equals(sha256(q.site)), 'another site');
  need((d[32] & 1) && (d[32] & 8) && (d[32] & 64) && Boolean(d[32] & 4) === q.verify && Boolean(d[32] & 128) === (q.credBlob !== undefined), 'wrong flags'); need(d.subarray(33, 53).every(v => v === 0), 'the counter and AAGUID must be zero');
  const size = d.readUInt16BE(53), id = d.subarray(55, 55 + size); need(id.equals(url(a.credential)) && size >= 16, 'wrong credential ID'); return {id, rest: d.subarray(55 + size)};
}
const p256 = [0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32];
await test('website makes a passkey', async () => {
  const q = make({}), r = await talk([q], {person: [true]}); first(NEW, r.answers[0]); const {id, rest} = attested(q, r.answers[0]);
  need(rest.length === 77 && rest.subarray(0, 10).equals(Buffer.from(p256)), 'not the first key type that the site listed, or wrong key form'); need(r.asked.length === 1 && r.asked[0].origin === shop, 'the person must see the full address');
  const s = r.changed; need(s.length === 1 && s[0].new === true && un(s[0].credential).equals(id) && s[0].site === 'shop.example' && un(s[0].userHandle).toString() === 'user-77' && s[0].userName === 'sam@shop.example' && !s[0].payments && !s[0].credBlob, 'the vault did not save it');
});
await extra(NEW, 'two new passkeys share nothing', async () => { const q = make({}), a = (await talk([q], {person: [true]})).answers[0], b = (await talk([q], {person: [true]})).answers[0], [x, y] = [attested(q, a), attested(q, b)]; need(!x.id.equals(y.id) && !x.rest.equals(y.rest), 'the same ID or key twice'); });
await extra(NEW, 'new passkey with small data and payments', async () => {
  const q = make({credBlob: Buffer.from(SMALL).toString('base64url'), payments: true}), r = await talk([q], {person: [true]}); need(r.answers[0]?.ok, 'refused'); need(attested(q, r.answers[0]).rest.subarray(77).equals(cat([0xa1], cborText('credBlob'), [0xf5])), 'the site must hear that its data was stored');
  need(r.changed[0]?.payments === true && un(r.changed[0].credBlob ?? '').toString() === SMALL, 'the data or the payment mark was not saved'); need(r.asked[0].payments === true, 'the person must see that it can confirm payments');
});
await extra(NEW, 'small data that is too large is not stored', async () => { const q = make({credBlob: randomBytes(1025).toString('base64url')}), r = await talk([q], {person: [true]}); need(r.answers[0]?.ok, 'refused'); need(attested(q, r.answers[0]).rest.subarray(77).equals(cat([0xa1], cborText('credBlob'), [0xf4])) && !r.changed[0].credBlob, 'the site must hear that it was not stored'); });
for (const [name, more, how] of [['new passkey that the person refuses', {}, {person: [null]}], ['new passkey when the save fails', {}, {person: [true], failSave: true}], ['new passkey of an unknown type', {types: ['made-up']}, {person: [true]}], ['new passkey for an account that has one', {...page('https://bank.example'), site: 'bank.example', exclude: [bankKey.p.get(1).toString('base64url')]}, {person: [true]}]])
  await extra(NEW, name, async () => { const r = await talk([make(more)], how); is(r.answers[0], {refused: 'denied'}); need(r.changed.length === 0 && r.asked.length === 1, 'it was saved, or the person was not asked'); });
for (const [name, more] of [['new passkey for another site', {site: 'bank.example'}], ['new passkey over http', page('http://shop.example')], ['new passkey inside another page', {top: 'https://evil.example'}], ['new passkey for payments without checking the person', {payments: true, verify: false}]])
  await extra(NEW, name, async () => { const r = await talk([make(more)], {person: [true]}); is(r.answers[0], {refused: 'invalid'}); need(r.changed.length === 0 && r.asked.length === 0, 'the app went on'); });

const PAY = 'payments', payee = {payeeName: 'Bücher "Shop" \\ Co', payeeOrigin: 'https://shop.example'}, pay = more => ({op: 'payment', ...page('https://shop.example'), site: 'bank.example', challenge: randomBytes(32).toString('base64url'), allow: [bankKey.p.get(1).toString('base64url')], ...payee, total: {currency: 'CAD', value: '25.00'}, instrument: {displayName: 'Everyday account', details: 'ends in 1234'}, ...more});
const paid = (q, a) => {
  const {data, client} = R.paymentMessage(new Map([...bankKey.p, [10, true]]), {site: q.site, origin: q.origin, challenge: url(q.challenge), payeeName: q.payeeName, payeeOrigin: q.payeeOrigin, ...q.total, account: q.instrument.displayName, details: q.instrument.details, approved: true, verified: true});
  need(url(a.clientData).equals(client), 'the signed text differs from the format'); need(signed(bankKey.p, a).equals(data), 'wrong authenticator data');
};
await test('a shop asks the person to confirm a payment', async () => {
  const q = pay(), r = await talk([q], yes); first(PAY, r.answers[0]); paid(q, r.answers[0]); const s = r.asked[0];
  need(r.asked.length === 1 && s.origin === q.origin && s.payeeName === payee.payeeName && s.payeeOrigin === payee.payeeOrigin && s.value === '25.00' && s.currency === 'CAD' && s.account === 'Everyday account' && s.details === 'ends in 1234', 'the person must see the shop, the payee, the amount, the currency and the account');
});
await extra(PAY, 'payment on the bank\'s own site, without details', async () => { const q = pay({...page('https://bank.example'), payeeName: undefined, instrument: {displayName: 'Savings'}, total: {currency: 'JPY', value: '1200'}}), {answers: [a]} = await talk([q], yes); need(a?.ok, 'refused'); paid(q, a); });
await extra(PAY, 'one approval confirms one payment', async () => { const r = await talk([pay(), pay({total: {currency: 'CAD', value: '9999.00'}})], yes); need(r.answers[0]?.ok, 'refused'); is(r.answers[1], {refused: 'denied'}); });
await extra(PAY, 'passkey that may not confirm payments', async () => is((await talk([pay({site: plainKey.p.get(2), allow: [plainKey.p.get(1).toString('base64url')]})], {person: [plainKey.id]})).answers[0], {refused: 'denied'}));
await extra(PAY, 'payment that the person refuses', async () => is((await talk([pay()], {person: [null]})).answers[0], {refused: 'denied'}));
for (const [name, more] of [['negative amount', {total: {currency: 'CAD', value: '-5'}}], ['amount with a comma', {total: {currency: 'CAD', value: '1,000'}}], ['amount as a number', {total: {currency: 'CAD', value: 25}}], ['currency in small letters', {total: {currency: 'cad', value: '5'}}], ['no payee', {payeeName: undefined, payeeOrigin: undefined}], ['payee without https', {payeeOrigin: 'http://shop.example'}], ['payee text that changes direction', {payeeName: 'Shop\u202e'}],
  ['account with a line break', {instrument: {displayName: 'Bank\nPaid'}}], ['picture that must be shown', {instrument: {displayName: 'Bank', iconMustBeShown: true}}], ['no passkey named', {allow: []}], ['request for website data', {largeBlob: {read: true}}], ['payment form inside another page', {top: 'https://evil.example'}]])
  await extra(PAY, 'payment with a problem: ' + name, async () => { const r = await talk([pay(more)], yes); is(r.answers[0], {refused: 'invalid'}); need(r.asked.length === 0, 'the person was asked'); });

const CARD = 'cards and addresses', want = (kind, origin = 'https://shop.example') => ({op: 'details', ...page(origin), kind});
await test('card without its PIN', async () => { const r = await talk([want('card')], {person: ['c1']}); first(CARD, r.answers[0]); const {pin, ...fields} = details[0].fields; is(r.answers[0].fields, fields); need(r.asked[0].origin === 'https://shop.example', 'the person must see the full address'); });
await extra(CARD, 'address', async () => is((await talk([want('address')], {person: ['a1']})).answers[0].fields, details[2].fields));
await extra(CARD, 'card for one website', async () => { const r = await talk([want('card'), want('card', bank)], {person: ['c2', 'c2']}); need(r.answers[0]?.ok, 'refused on its own website'); is(r.answers[1], {refused: 'denied'}); });
await extra(CARD, 'card when an address was asked for', async () => is((await talk([want('address')], {person: ['c1']})).answers[0], {refused: 'denied'}));
await extra(CARD, 'card that the person refuses', async () => is((await talk([want('card')], {person: [null]})).answers[0], {refused: 'denied'}));
await extra(CARD, 'card while locked', async () => is((await talk([want('card')], {person: ['c1'], locked: true})).answers[0], {refused: 'locked'}));
for (const [name, q] of [['identity document', want('document')], ['card form inside another page', {...want('card'), top: 'https://evil.example'}], ['card over http', want('card', 'http://shop.example')]]) await extra(CARD, name, async () => { const r = await talk([q], {person: ['c1']}); is(r.answers[0], {refused: 'invalid'}); need(r.asked.length === 0, 'the person was asked'); });

// ---- What a dishonest helper may try ----
const denied = {refused: 'denied'}, invalid = {refused: 'invalid'};
await one('login while locked', fill(bank), {refused: 'locked'}, {person: ['1'], locked: true});
await one('login that the person refuses', fill(bank), denied, {person: [null]});
await test('a site with no login looks the same as a refusal', async () => {
  const r = await talk([fill('https://unknown.example')], {person: ['1']});
  is(r.answers[0], denied);
  need(r.asked.length === 1, 'the app must still ask, or the quick answer gives it away');
});
await one('item of another site', fill(bank), denied, {person: ['3']});
await test('one approval gives one login', async () => {
  const r = await talk([fill(bank), fill(bank), fill('https://mail.example')], {person: ['1']});
  is(r.answers[0], bankLogin); is(r.answers[1], denied); is(r.answers[2], denied);
  need(r.asked.length === 3, 'every request needs its own question');
});
await one('host under the saved one', fill('https://login.bank.example'), denied, {person: ['1']});
await one('host above the saved one', fill('https://example.com'), denied, {person: ['4']});
for (const [name, origin] of [['plain http', 'http://bank.example'], ['a port', bank + ':8443'], ['a path', bank + '/login'], ['a final slash', bank + '/'], ['a name before the host', 'https://bank.example@evil.example'],
  ['capitals', 'https://Bank.example'], ['a lookalike letter', 'https://bаnk.example'], ['a space', bank + ' '], ['a final dot', bank + '.'], ['an IP address', 'https://127.0.0.1'], ['a file', 'file:///bank.example'],
  ['no origin', 'null'], ['nothing', '']]) await test('address with ' + name, async () => {
  const r = await talk([fill(origin)], {person: ['1']});
  is(r.answers[0], invalid); need(r.asked.length === 0, 'the person was asked about a bad address');
});
await one('login form inside another page', fill(bank, {top: 'https://evil.example'}), invalid, {person: ['1']});
for (const op of ['list', 'search', 'export', 'root', 'toString', '__proto__']) await one(`request for "${op}"`, {op}, invalid, {person: ['1']});
await one('unknown field', fill(bank, {all: true}), invalid, {person: ['1']});
await one('missing field', {op: 'fill', origin: bank}, invalid, {person: ['1']});
await one('address as a list', {op: 'fill', origin: [bank], top: [bank]}, invalid, {person: ['1']});
await one('body that is not an object', '[]', invalid);
await one('body that is not JSON', 'fill', invalid);
await test('save that the person refuses', async () => {
  const r = await talk([{op: 'save', ...page(bank), username: 'sam', password: 'x'}], {person: [null]});
  is(r.answers[0], denied); need(r.saved.length === 0, 'it was saved');
});
const k = supported[0], other = keys.find(x => x !== k);
await one('passkey for a lookalike site', signIn(k, page('https://evil-' + k.p.get(2))), invalid, {person: [k.id]});
await one('passkey asked for by another page', signIn(k, page('https://evil.example')), invalid, {person: [k.id]});
await one('passkey over http', signIn(k, page('http://' + k.p.get(2))), invalid, {person: [k.id]});
await one('passkey inside another page', signIn(k, {top: 'https://evil.example'}), invalid, {person: [k.id]});
await one('passkey of another site', signIn(k), denied, {person: [other.id]});
await one('passkey that the site did not allow', signIn(k, {allow: [randomBytes(32).toString('base64url')]}), denied, {person: [k.id]});
await one('passkey that the person refuses', signIn(k), denied, {person: [null]});
await one('hash to sign, made by the helper', signIn(k, {clientDataHash: b64(randomBytes(32))}), invalid, {person: [k.id]});

// After a bad message the session is over, even for good messages.
const good = fill(bank), ends = (name, bad, how) => test('session ends after ' + name, async () => {
  const r = await talk([{op: 'status'}, bad, ({seal}) => seal(good, 2), ({seal}) => seal(good, 3)], {person: ['1', '1'], ...how});
  is(r.answers[0], {ok: true, locked: false});
  need(r.answers.slice(1).every(a => a === null), 'the app still answered');
  need(r.asked.length === 0, 'the person was asked');
});
await ends('a repeated message', ({seal}) => seal({op: 'status'}, 1));
await ends('a skipped number', ({seal}) => seal(good, 3));
await ends('a changed message', ({seal}) => { const x = seal(good, 2); x[60] ^= 1; return x; });
await ends('a changed prefix', ({seal}) => { const x = seal(good, 2); x[9] ^= 1; return x; });
await ends("a message made with the app's key", ({seal, session}) => seal(good, 2, {key: session.subarray(32)}));
await ends('a message marked as an answer', ({seal}) => seal(good, 2, {kind: 4}));
await ends('padding that is not zero', ({seal}) => seal(good, 2, {pad: j => cat(u32(j.length), j, Buffer.alloc(1020 - j.length, 1))}));
await ends('a length beyond the message', ({seal}) => seal(good, 2, {pad: j => cat(u32(5000), j, Buffer.alloc(1020 - j.length))}));
await ends('extra padding', ({seal}) => seal(good, 2, {pad: j => cat(u32(j.length), j, Buffer.alloc(2044 - j.length))}));
await ends('a message that is too large', ({seal}) => seal({op: 'x'.repeat(66000)}, 2));
await ends('a second hello', ({hello}) => hello);
await ends('an empty message', () => Buffer.alloc(0));
await test('helper that was never paired', async () => {
  const r = await talk([good], {wrongCode: true, person: ['1']});
  need(r.welcome === null && r.answers[0] === null && r.asked.length === 0, 'the app answered');
});
await test('helper that knows the connection ID but not the key', async () => {
  const r = await talk([good], {wrongCode: 'key', person: ['1']});
  need(r.answers[0] === null && r.asked.length === 0, 'the app answered');
});
finish('Connection, app side', results, [
  'Covers the app only. An extension must be checked in a real browser with the list in references/extension.md.',
  'Not tested: the real approval window, the 60-second limit, pairing and removal, the activity log, and whether the person can tell that nothing matched.',
  'Payments were tried with made-up requests only, never with a browser or a bank.',
  'ML-DSA passkeys are left out, because many crypto libraries can\'t sign with them yet.',
  'Passing does NOT mean that the app is secure. Use made-up data only until a person who knows security has reviewed it.'], data);
