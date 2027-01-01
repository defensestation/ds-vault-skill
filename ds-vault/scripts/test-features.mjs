// Tests the features around a vault: sharing one item, cards and letters, pairing, trusted people,
// passkeys, one-time codes, permissions for applications, witnesses, mirrors
// and hidden activity.
//   node test-features.mjs [--group sharing,codes] [--data format.json] -- <program> [arguments]
// Needs OpenSSL 3.5 or newer. Set OPENSSL to choose the binary.
import {mkdtempSync, readFileSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {randomBytes} from 'node:crypto';
import {NotBuilt, ask, b64, contentsOf, findData, finish, loadReader, need, options, sha384, suite, un} from './common.mjs';

const GROUPS = ['sharing', 'people', 'passkeys', 'codes', 'applications', 'witnesses', 'hiding', 'letters', 'questions'];
const {flags, command} = options(process.argv.slice(2)), only = flags.group?.split(',') ?? GROUPS;
if (!command.length || !only.every(g => GROUPS.includes(g))) { console.error(`usage: node test-features.mjs [--group ${GROUPS.join(',')}] [--data format.json] -- <program> [arguments]`); process.exit(2); }
const data = findData(flags.data), f = JSON.parse(readFileSync(data, 'utf8')), R = await loadReader(data), {same, cat, parse} = R;
const {test, results} = suite(), hex = x => x.toString('hex'), vault = un(f.vault), K = f.keys, minute = 29800100n;
const laptop = {...f.writers.laptop}, phone = f.writers.phone, extraSecrets = {[f.lockers.sensitive]: f.extraSecret};
const state = {vault: f.vault, root: f.root, extraSecrets, accepted: {tip: f.accepted, record: f.acceptedRecord}, tip: b64(un(f.register).subarray(8)), boxes: f.store, device: laptop, now: String(minute)};
const open = s => { const x = {root: un(s.root), vault, store: s.boxes, tip: un(s.tip), accepted: {tip: un(s.accepted.tip), record: un(s.accepted.record)}}, at = R.follow(x); return {...R.readVault({...x, at, extra: un(f.extraSecret)}), at}; };
const base = open(state), parts = contentsOf(R, base, un(f.root), f.store, extraSecrets), ID = name => b64(base.items.get(name).get(1));
const secrets = [f.root, f.extraSecret, f.expected.password, laptop.signingSeed, laptop.kemSeed, ...f.business.people.flatMap(p => [p.signingSeed, p.kemSeed])];

const missing = new Set(), worked = new Set();
async function send(part, q) {
  const a = await ask(command, q, {timeout: 120000, secrets});
  if (a.unsupported === true) { missing.add(part); throw new NotBuilt(part); }
  return a;
}
let group;
const good = (part, name, run) => only.includes(group) ? test(name, async () => { await run(q => send(part, q).then(a => { need(!a.refused, 'refused: ' + String(a.why ?? 'no reason given').slice(0, 160)); return a; })); worked.add(part); }) : undefined;
// A refusal counts only after the correct request worked.
const bad = (part, name, q) => only.includes(group) ? test('refuse: ' + name, async () => {
  if (missing.has(part)) throw new NotBuilt(part);
  need(worked.has(part), 'the correct request must work first');
  const a = await send(part, typeof q === 'function' ? q() : q);
  need(a.refused === true, 'accepted. It must be refused');
  need(Object.keys(a).every(k => ['refused', 'why'].includes(k)), 'refused, but the answer holds more than a reason');
}) : undefined;
const flip = (s, i) => { const x = un(s); x[i < 0 ? x.length + i : i] ^= 1; return b64(x); };
// Checks a save that goes with a feature. Items and history must stay whole.
function saved(from, a, action) {
  need(a.boxes && a.tip, 'the answer needs the save: boxes and tip');
  for (const [k, x] of Object.entries(a.boxes)) need(hex(sha384(un(x))) === k, 'a box is not named by its digest');
  const next = {...from, tip: a.tip, boxes: {...from.boxes, ...a.boxes}}, was = open(from), v = open(next);
  need(v.at.number === was.at.number + 1n, 'the tip does not name the next entry');
  need(v.items.size === was.items.size && R.same(v.record.get(9), was.record.get(9)), 'the save changed something else');
  const id = un(laptop.id), [, n, d] = v.cover.get(6).find(x => same(x[0], id));
  const page = R.readLog(R.kdf(un(from.root), 'activity', vault, 32), vault, id, un(laptop.signingKey), n, d, x => un(next.boxes[hex(x)])).at(-1);
  need(page.get(5).some(e => e[1] === action), 'the activity log does not show it');
  return [next, v, was];
}

// ---------------------------------------------------------------- Sharing one item and pairing
group = 'sharing';
const seconds = minute * 60n, expires = String(seconds + 3600n), S = 'sending an item', toFriend = {op: 'share', ...state, item: ID('Example bank'), recipientKey: K.friend.kemKey, expires};
const receive = (message, more) => ({op: 'receive', message, senderKey: laptop.signingKey, recipientKey: K.friend.kemKey, recipientSeed: K.friend.kemSeed, now: String(seconds), seen: [], ...more});
const statement = m => parse(parse(un(m))[0]);
let sent, after;
await good(S, 'send one item', async go => {
  const a = await go(toFriend), [next, v, was] = saved(state, a, 7n), s = statement(a.message);
  need(s.get(7) === was.control.get(9) && v.control.get(9) === was.control.get(9) + 1n, 'take the serial from field 9 of the control box and raise the field in the same save');
  need(same(s.get(2), un(laptop.id)) && String(s.get(8)) === expires, 'the sender or the expiry is wrong');
  need(same(R.receive(receive(a.message), seconds).get(1), un(toFriend.item)), 'another item arrived');
  sent = a.message; after = next;
});
await good(S, 'send another item with a new serial', async go => {
  const q = {...toFriend, ...after, item: ID('Orders database')}, a = await go(q);
  saved(after, a, 7n); R.receive(receive(a.message), seconds);
  need(statement(a.message).get(7) !== statement(sent).get(7), 'a serial was used twice');
  need(!same(parse(un(a.message))[1], parse(un(sent))[1]), 'the one-time key was used twice');
});
await bad(S, 'send an item that does not exist', {...toFriend, item: b64(Buffer.alloc(32, 9))});
await bad(S, 'send to a key without its X25519 part', {...toFriend, recipientKey: b64(un(K.friend.kemKey).subarray(0, 1568))});
await bad(S, 'send to a key that cancels X25519', {...toFriend, recipientKey: b64(cat(un(K.friend.kemKey).subarray(0, 1568), Buffer.alloc(32)))});
await bad(S, 'send an item that has already expired', {...toFriend, expires: String(seconds - 1n)});
await bad(S, 'send from a removed device', {...toFriend, device: f.writers.removed});
await good('receiving an item', 'receive an item once', async go => {
  const d = f.delivery, q = {...receive(d.message), senderKey: d.senderKey, recipientKey: d.recipientKey, recipientSeed: d.recipientSeed, now: String(29800000n * 60n)}, a = await go(q), s = statement(d.message);
  need(a.itemID === b64(s.get(4)) && a.serial === String(s.get(7)), 'the answer needs the item ID and the serial');
  const again = await send('receiving an item', {...q, seen: [{vault: b64(s.get(1)), serial: a.serial}]});
  need(again.refused === true, 'the same delivery was accepted twice');
});
const P = 'pairing a device', secret = b64(randomBytes(32)), pairing = {op: 'send-pairing', ...state, newDevice: phone, pairingSecret: secret};
await good(P, 'send the root to a device that was added', async go => {
  const a = await go(pairing), got = R.pair({message: a.message, sponsorID: laptop.id, vault: f.vault, deviceID: phone.id, deviceSeed: phone.kemSeed}, un(secret)), s = statement(a.message);
  need(same(got, un(f.root)) && same(s.get(5), un(state.tip)) && s.get(4) === base.record.get(6), 'the root, tip or epoch is wrong');
});
await bad(P, 'send the root to a device that was not added', {...pairing, newDevice: K.joiner});
await bad(P, 'send the root to a device that was removed', {...pairing, newDevice: f.writers.removed});
await bad(P, 'send the root to keys that do not match the ID', {...pairing, newDevice: {...phone, kemKey: K.joiner.kemKey}});
await bad(P, 'send the root from a removed device', {...pairing, device: f.writers.removed});

// ---------------------------------------------------------------- Recovery through trusted people
group = 'people';
const people = K.people, D = 'sharing out the root', publicPart = ({id, signingKey, kemKey}) => ({id, signingKey, kemKey});
const deal = {op: 'deal', ...state, people: people.map(publicPart), owner: 'Sam', contacts: ['sam@example.test'], card: f.locationCard, hours: 72};
const fresh = f.people.newDevice, joiner = K.joiner, inOrder = (d, trustees = people) => d.get(4).map(id => trustees.find(p => p.id === b64(id)));
const business = f.business, businessDeal = 'sharing out the root to five people';
const checkDeal = (trustees, required) => async go => {
  const q = {...deal, people: trustees.map(publicPart)};
  const runs = [await go(q), await go(q)], ds = runs.map(a => R.readDealing(un(a.dealing)));
  runs.forEach((a, n) => {
    const d = ds[n]; need(same(d.get(1), vault) && same(d.get(3), base.record.get(9)) && d.get(6) === 72n && a.shares.length === trustees.length && d.get(4).length === trustees.length, 'the dealing is wrong');
    const held = inOrder(d, trustees).map((p, i) => {
      const s = R.takeShare(un(a.shares.find(x => x.person === p.id).message), un(p.kemSeed), un(laptop.id), un(p.id));
      need(s.contents.get(1) === 'Sam' && s.contents.get(4).join() === deal.contacts.join() && same(s.contents.get(3), un(deal.card)) && same(s.dealing.digest, d.digest), 'a share has other contents');
      for (const [, part] of s.parts) need(new Set(part).size > 8 && !same(part, un(f.root)), 'a part is not random');
      return {...s, number: BigInt(i + 1)};
    });
    need(same(R.rootFrom(...held.slice(0, required)), un(f.root)), 'the parts do not give the root');
  });
  need(!same(ds[0].get(2), ds[1].get(2)) && ds[0].get(5).every((x, i) => !same(x, ds[1].get(5)[i])), 'two dealings share a part');
};
await good(D, 'share the root out to three people', checkDeal(people, 2));
await good(businessDeal, 'share the root out to five people', checkDeal(business.people, 3));
await bad(businessDeal, 'unsupported four-person preset', {...deal, people: business.people.slice(0, 4).map(publicPart)});
for (const [name, more] of [['share out to two people', {people: deal.people.slice(0, 2)}], ['share out to one person twice', {people: [deal.people[0], deal.people[0], deal.people[1]]}],
  ['a waiting period under a day', {hours: 23}], ['a waiting period over 30 days', {hours: 721}], ['a person whose ID does not match', {people: [{...deal.people[0], kemKey: joiner.kemKey}, ...deal.people.slice(1)]}],
  ['no way to reach the owner', {contacts: []}], ['a removed device that shares out the root', {device: f.writers.removed}], ['a device of the vault as a trusted person', {people: [publicPart(phone), ...deal.people.slice(1)]}]]) await bad(D, name, {...deal, ...more});
// From here on the published shares are used, so each part stands alone.
const order = inOrder(R.readDealing(un(f.people.dealing))), T = 'taking a share', take = (i, more) => ({op: 'take-share', message: f.people.shares[i], person: order[i], sender: f.people.senderID, ...more});
await good(T, 'take a share and give a receipt', async go => {
  const a = await go(take(0)), [d, signing, kem, signature] = parse(un(a.receipt));
  need(a.owner === 'Sam' && same(d, R.hash('dealing', un(f.people.dealing))) && b64(R.deviceID(signing, kem)) === order[0].id, 'the receipt or the owner is wrong');
  R.verify(signing, 'receipt', d, signature);
});
await bad(T, "take someone else's share", take(0, {person: order[1]}));
await bad(T, 'take a share from an unknown sender', take(0, {sender: joiner.id}));
await bad(T, 'take a changed share', take(0, {message: flip(f.people.shares[0], -1)}));
const start = 29800000n, N = 'warning the owner', notice = {...take(0), op: 'notice', newDevice: joiner.id, now: String(start)}, record = f.people.record;
await good(N, 'send a notice', async go => {
  const n = R.readNotice(un((await go(notice)).notice), R.recordOf(un(record)));
  need(b64(n.get(3)) === joiner.id && n.get(4) === start && n.get(5) === start + 72n * 60n, 'the device or the times are wrong');
});
await good(N, 'read a notice', async go => need((await go({op: 'read-notice', notice: f.people.notice, record})).newDevice === fresh.id, 'another device'));
for (const [name, x] of [['a notice from a stranger', f.people.strangerNotice], ['a notice about an old dealing', f.people.oldNotice]]) await bad(N, name, {op: 'read-notice', notice: x, record});
const L = 'releasing a share', release = {...take(1), op: 'release', newDevice: publicPart(joiner), asked: String(start), now: String(start + 72n * 60n), recognised: true, objected: false};
await good(L, 'release a share after the wait', async go => {
  const r = R.takeRelease(un((await go(release)).release), {id: un(joiner.id), seed: un(joiner.kemSeed)}); need(r.number === 2n, 'another person');
});
for (const [name, more] of [['release one minute early', {now: String(start + 72n * 60n - 1n)}], ['release before it was asked for', {now: String(start - 1n)}], ['release to someone who was not recognised', {recognised: false}], ['release after an objection', {objected: true}],
  ['release to keys that do not match the ID', {newDevice: {...publicPart(joiner), kemKey: phone.kemKey}}]]) await bad(L, name, {...release, ...more});
const J = 'joining the parts', joinAll = (...releases) => ({op: 'join', releases, device: {id: fresh.id, kemSeed: fresh.seed}}), Q = f.people;
await good(J, 'any two people give the root', async go => { for (const [i, j] of [[0, 1], [0, 2], [2, 1]]) need((await go(joinAll(Q.releases[i], Q.releases[j]))).root === f.root, 'another root'); });
for (const [name, xs] of [['one person alone', [Q.releases[0]]], ['one person twice', [Q.releases[0], Q.releases[0]]], ['a false part', [Q.falsePart, Q.releases[1]]], ['someone who answers for another', [Q.releases[0], Q.otherPerson]],
  ['two different dealings', [Q.releases[0], Q.otherDealing]], ['a release for another device', [Q.releases[0], Q.otherDevice]]]) await bad(J, name, joinAll(...xs));

const businessJoin = 'business recovery', br = business.releases;
await good(businessJoin, 'any three of five people give the root', async go => {
  for (let i = 0; i < 5; i++) for (let j = i + 1; j < 5; j++) for (let k = j + 1; k < 5; k++)
    need((await go(joinAll(br[k], br[i], br[j]))).root === f.root, 'another root');
});
for (const [name, xs] of [['only two of five', br.slice(0, 2)], ['a repeated business trustee', [br[0], br[1], br[0]]],
  ['a business part was altered', [br[0], br[1], business.falsePart]], ['a previous business dealing', [br[0], br[2], business.otherDealing]],
  ['family and business releases together', [br[0], br[1], Q.releases[0]]]]) await bad(businessJoin, name, joinAll(...xs));
const fifth = {...release, person: business.people[4], message: business.shares[4]};
await good('releasing a business share', 'fifth trustee releases after the wait', async go => {
  const r = R.takeRelease(un((await go(fifth)).release), {id: un(joiner.id), seed: un(joiner.kemSeed)});
  need(r.number === 5n && same(r.dealing.digest, R.hash('dealing', un(business.dealing))), 'wrong trustee or dealing');
});
await bad('releasing a business share', 'business release before the wait', {...fifth, now: String(start)});

// ---------------------------------------------------------------- Passkeys
group = 'passkeys';
const W = 'signing in with a passkey', signIn = s => ({op: 'sign-in', ...state, item: ID(s.item), site: s.site, origin: s.origin, challenge: b64(randomBytes(32)), approved: true, verified: s.verified, prfInput: s.prfInput});
for (const s of f.passkeys.signIns.flatMap(s => [s, {...s, verified: !s.verified}])) await good(W, `sign in: ${s.item}, person verified: ${s.verified}`, async go => {
  const q = signIn(s), a = await go(q), p = base.items.get(s.item).get(8), x = R.signInMessage(p, {site: q.site, origin: q.origin, challenge: un(q.challenge), approved: true, verified: q.verified, saved: true});
  need(same(un(a.clientData), x.client) && same(un(a.authenticatorData), x.data), 'the signed data is wrong');
  R.verifySignIn(p, x.message, un(a.signature));
  need(a.credential === b64(p.get(1)) && a.userHandle === b64(p.get(3)), 'the credential or the user handle is wrong');
  if (s.prfInput) need(a.prf === b64(R.prf(p, s.verified, un(s.prfInput))), 'the PRF output is wrong');
  need(!JSON.stringify(a).includes(b64(p.get(4))), 'the private key left the key holder');
});
const visit = signIn(f.passkeys.signIns[0]), site = visit.site;
for (const [name, more] of [['a page without https', {origin: 'http://' + site}], ['a similar site', {origin: 'https://evil-' + site}], ['the site as part of another one', {origin: `https://${site}.evil.test`}],
  ['another site', {site: 'evil.test', origin: 'https://evil.test'}], ['a wider site', {site: site.split('.').at(-1), origin: 'https://' + site}], ['a sign-in that nobody approved', {approved: false}], ['a login instead of a passkey', {item: ID('Example bank')}]]) await bad(W, name, {...visit, ...more});

// ---------------------------------------------------------------- One-time codes
group = 'codes';
const C = 'one-time codes', b32 = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', digits = n => Buffer.from('1234567890'.repeat(7).slice(0, n)), code = (url, now) => ({op: 'code', url: 'otpauth://totp/' + url, now: String(now)});
const cbor = xs => R.encode(xs.map(x => typeof x === 'number' ? BigInt(x) : x));
// The examples of RFC 6238, appendix B.
for (const [now, ...want] of [[59, '94287082', '46119246', '90693936'], [1111111109, '07081804', '68084774', '25091201'], [20000000000, '65353130', '77737706', '47863826']])
  await good(C, `the three codes of RFC 6238 at ${now}`, async go => { for (const [i, w] of want.entries()) { const a = await go({op: 'code', value: b64(cbor([i + 1, 8, 30, digits([20, 32, 64][i])])), now: String(now)}); need(a.code === w, `${a.code}, not ${w}`); } });
await good(C, 'add a code from a website', async go => {
  const plain = b64(cbor([1, 6, 30, digits(20)]));
  for (const [url, value, want] of [[`Example:sam?secret=${b32}&issuer=Example`, plain, '081804'], [`x?secret=${b32.toLowerCase().replace(/(.{4})/g, '$1%20')}`, plain, '081804'],
    [`x?secret=${b32}&algorithm=SHA1&digits=8&period=60`, b64(cbor([1, 8, 60, digits(20)]))], [`x?secret=${b32}&algorithm=SHA256`, b64(cbor([2, 6, 30, digits(20)]))]]) {
    const a = await go(code(url, 1111111109)); need(a.value === value, 'the stored value is wrong'); need(a.code === (want ?? R.codeAt(un(value), 1111111109)), 'the code is wrong');
  }
});
for (const [name, q] of [['a code that counts', {...code('', 59), url: `otpauth://hotp/x?secret=${b32}&counter=1`}], ['an unknown algorithm', code(`x?secret=${b32}&algorithm=MD5`, 59)], ['a part that appears twice', code(`x?secret=${b32}&secret=${b32}`, 59)],
  ['no secret', code('x?digits=6', 59)], ['a secret that is not base 32', code(`x?secret=${b32}0189`, 59)], ['a secret that is too short', code('x?secret=GEZDGNBV', 59)], ['5 digits', code(`x?secret=${b32}&digits=5`, 59)], ['no period', code(`x?secret=${b32}&period=0`, 59)],
  ['another kind of address', {...code('', 59), url: `https://totp/x?secret=${b32}`}]]) await bad(C, name, q);

// ---------------------------------------------------------------- Applications and agents
group = 'applications';
const A = 'permissions for applications', H = f.hosts, host = {...state, tip: H.vault.tip, boxes: {...f.store, ...Object.fromEntries(H.vault.boxes.map(x => [hex(sha384(un(x))), x]))}}, hv = open(host);
const orders = ID('Orders database'), releaseKey = ID('Release signing'), pending = n => hv.control.get(5).find(x => x.get(1) === BigInt(n));
const use = more => ({op: 'use', ...host, app: H.app, measurement: H.measurement, item: orders, action: 3, recent: [], ...more});
const spend = (n, more) => { const x = pending(n); return use({item: b64(x.get(4)), action: Number(x.get(5)), number: String(n), nonce: b64(x.get(2)), digest: b64(x.get(6)), now: String(x.get(7) - 1n), ...more}); };
await good(A, 'use a standing permission', async go => { need((await go(use())).allowed === true, 'not allowed'); });
const limited = ago => use({action: 1, recent: ago.map(n => String(minute - BigInt(n)))});
await good(A, 'count only the uses of the last hour', async go => { need((await go(limited([5, 61, 200]))).allowed === true, 'not allowed'); });
const end = hv.control.get(4)[0].get(5);
for (const [name, q] of [['more uses in an hour than allowed', limited([5, 59])], ['an action without a permission', use({action: 4})], ['another item', use({item: ID('Example bank')})], ['a passkey', use({item: ID('Passkey for bank.example')})],
  ['another application', use({app: b64(Buffer.alloc(32, 9))})], ['a changed program', use({measurement: b64(Buffer.alloc(48, 9))})], ['a suspended application', use({app: H.suspended, measurement: H.suspendedMeasurement})],
  ['a permission that expired', use({now: String(end)})], ['a permission from before the item was edited', use({action: 2})], ['a permission from before a restart', use({action: 5})], ['a permission from before a change of devices', use({action: 6})],
  ['a one-use action with a standing permission', use({action: 7})], ['an old copy of the vault', use({tip: f.accepted, accepted: {tip: state.tip, record: b64(base.at.raw)}})]]) await bad(A, name, q);
const O = 'one-use approvals', receipt = (v, n) => v.control.get(6).find(x => x.get(1) === BigInt(n));
let spent;
await good(O, 'spend an approval before acting on it', async go => {
  const q = spend(2), a = await go(q), x = pending(2), [next, v] = saved(host, a, x.get(5)), r = receipt(v, 2);
  need(a.allowed === true && !v.control.get(5).some(y => y.get(1) === 2n), 'the approval is still there');
  need(r && r.get(7) === 1n && same(r.get(5), x.get(6)) && same(r.get(2), x.get(3)) && same(r.get(3), x.get(4)) && r.get(4) === x.get(5), 'the receipt is missing, wrong or claims a result');
  need(v.control.get(5).length === 2 && v.control.get(9) === hv.control.get(9), 'another approval changed');
  spent = next;
});
await bad(O, 'the same approval again', () => ({...spend(2), ...spent, now: spend(2).now}));
for (const [name, q] of [['other bytes than approved', spend(2, {digest: b64(Buffer.alloc(48, 9))})], ['another nonce', spend(2, {nonce: b64(Buffer.alloc(32, 9))})], ['another action', spend(2, {action: 5})], ['another item', spend(2, {item: orders})], ['another application', spend(2, {app: H.suspended, measurement: H.suspendedMeasurement})],
  ['an approval that expired', spend(2, {now: String(pending(2)?.get(7) ?? 0)})], ['an approval from before a change of devices', spend(3)], ['an approval number that does not exist', {...spend(2), number: '99'}]]) await bad(O, name, q);
const settle = (s, outcome) => ({op: 'settle', ...s, number: '2', outcome});
await good(O, 'record what happened', async go => {
  let [s, v] = saved(spent, await go(settle(spent, 'unknown')), 4n); need(receipt(v, 2).get(7) === 4n, 'the outcome must be unknown');
  [s, v] = saved(s, await go(settle(s, 'confirmed')), 4n); need(receipt(v, 2).get(7) === 2n, 'the outcome must be confirmed');
  need((await send(O, settle(s, 'failed'))).refused === true, 'a final outcome was changed');
});

await bad(O, 'a result for an approval that was never used', () => ({...settle(spent, 'confirmed'), number: '99'}));

// ---------------------------------------------------------------- Questions from programs and agents
group = 'questions';
{
const QS = 'questions from programs', W = f.services, asking = {...state, now: '29800010', tip: W.vault.tip, boxes: {...f.store, ...Object.fromEntries(W.vault.boxes.map(x => [hex(sha384(un(x))), x]))}}, qv = open(asking), openAsk = ask => qv.control.get(14).find(x => b64(x.get(1)) === ask);
const answer = (ask, yes, more) => ({op: 'answer', ...asking, ask, yes, ...more}), revisionOf = id => [...qv.items.values()].find(i => same(i.get(1), id)).get(3);
await good(QS, 'show every open question as it is', async go => {
  const {questions: xs} = await go({op: 'questions', ...asking}); need(Array.isArray(xs) && xs.length === 2, 'there are two open questions');
  for (const x of qv.control.get(14)) { const [op, item, a] = parse(x.get(3)), s = xs.find(y => y.ask === b64(x.get(1))); need(s && s.app === b64(x.get(2)) && s.item === b64(item) && s.action === op && s.why === x.get(4) && s.ends === String(x.get(6)), 'a question is missing or wrong');
    if (op === 'call') { const [method, address, headers, body] = parse(a); need(s.method === method && s.url === address && JSON.stringify(s.headers) === JSON.stringify(headers) && s.body === b64(body), 'show the method, the full address, all headers and the body from the saved bytes'); } else need(s.message === b64(a), 'show the message itself'); }
  need((await go({op: 'questions', ...asking, now: '29800120'})).questions.length === 0, 'a question is still shown after its end');
});
for (const [name, ask] of [['a web request', W.asks.refund], ['a signature', W.asks.sign]]) await good(QS, 'say yes to ' + name, async go => {
  const x = openAsk(ask), [, item] = parse(x.get(3)), action = R.parse(x.get(3))[0] === 'sign' ? 4n : 13n, a = await go(answer(ask, true)), [, v] = saved(asking, a, action);
  R.checkYes(qv.control, v.control, x.get(1), BigInt(asking.now), {revision: revisionOf(item), epoch: qv.record.get(6)}); need(v.control.get(5).at(-1).get(2).equals(x.get(1)), 'the approval is wrong');
});
await good(QS, 'say no', async go => { const [, v] = saved(asking, await go(answer(W.asks.refund, false)), 13n), want = new Map(qv.control).set(14, qv.control.get(14).filter(x => b64(x.get(1)) !== W.asks.refund)); need(same(R.encode(want), R.encode(v.control)), 'a no removes the question and changes nothing else'); });
for (const [name, q] of [['a question that ended', answer(W.asks.refund, true, {now: '29800120'})], ['a question that nobody asked', answer(b64(randomBytes(32)), true)], ['a yes from a removed device', answer(W.asks.refund, true, {device: f.writers.removed})], ['a question that was answered already', answer(W.asks.refund, true, {tip: W.approved.tip, boxes: {...asking.boxes, ...Object.fromEntries(W.approved.boxes.map(x => [hex(sha384(un(x))), x]))}})]]) await bad(QS, name, q);
}

// ---------------------------------------------------------------- Witnesses and mirrors
group = 'witnesses';
const X = 'checking witnesses', cert = more => ({op: 'certificate', certificate: f.witness.certificate, group: f.witness.group, ...more});
await good(X, 'accept enough witnesses', async go => { const a = await go(cert()), s = parse(parse(un(f.witness.certificate))[1]); need(a.tip === b64(s[2]) && a.slot === String(s[1]), 'another slot or tip'); });
for (const [name, more] of [['too few witnesses', {certificate: f.witness.tooFew}], ['one witness twice', {certificate: f.witness.repeated}], ['a stranger', {certificate: f.witness.stranger}], ['another group', {group: b64(Buffer.alloc(32))}]]) await bad(X, name, cert(more));
const V = 'being a witness', work = mkdtempSync(join(tmpdir(), 'vault-witness-')), members = K.witnesses, circle = parse(un(f.witness.certificate))[0], rid = R.hash('witnesses', circle).subarray(0, 32);
const tip = n => { const x = Buffer.concat([R.u64(n), randomBytes(48)]); return b64(x); }, vote = (slot, t, member = members[0]) => ({op: 'vote', state: work, group: b64(circle), slot: String(slot), tip: t, member});
const t1 = tip(1);
await good(V, 'sign one tip for each slot, also after a restart', async go => {
  for (const slot of [1, 1, 2]) { const a = await go(vote(slot, t1)); need(a.signingKey === members[0].signingKey, 'another key'); R.verify(un(a.signingKey), 'witness', R.encode([rid, BigInt(slot), un(t1)]), un(a.signature)); }
});
await bad(V, 'a second tip for the same slot', vote(1, tip(1)));
await bad(V, 'a tip of the wrong size', vote(8, b64(randomBytes(55))));
await bad(V, 'a witness outside the group', vote(9, t1, K.friend));
await good(V, 'sign one tip when six arrive at once', async () => {
  for (let slot = 20; slot < 25; slot++) { const xs = await Promise.all(Array.from({length: 6}, () => send(V, vote(slot, tip(slot))))); need(xs.filter(a => !a.refused).length === 1, `${xs.filter(a => !a.refused).length} tips were signed`); }
});
rmSync(work, {recursive: true, force: true});
const Y = 'comparing mirrors', compare = (main, ...mirrors) => ({op: 'compare', main, mirrors});
await good(Y, 'accept a mirror that lags', async go => { await go(compare(state.tip, f.accepted, state.tip)); });
for (const [name, q] of [['a mirror that is ahead', compare(f.accepted, state.tip)], ['a mirror with another version', compare(f.fork.tip, state.tip)], ['one honest mirror among old ones', compare(f.accepted, f.accepted, state.tip)]]) await bad(Y, name, q);

// ---------------------------------------------------------------- Hiding activity
group = 'hiding';
const Z = 'hiding activity', keys = Array.from({length: 3}, () => b64(randomBytes(32))), channel = b64(randomBytes(32)), message = randomBytes(9000);
const round = {group: b64(randomBytes(32)), slotSize: 16384, slots: 2, members: 3, round: '7'}, put = (i, messages, more) => ({op: 'round-send', ...round, channelKey: channel, memberKey: keys[i], messages, ...more});
const mix = (contributions, more) => ({op: 'round-mix', ...round, memberKeys: keys, relay: K.relay, contributions, ...more}), read = (publication, more) => ({op: 'round-read', ...round, publication, relayKey: K.relay.signingKey, channelKeys: [channel], ...more});
const header = r => cat('VLTP', [1, 0, 1, 0], un(r.group), R.u32(r.slotSize), R.u32(r.slots), R.u32(r.members), R.u64(r.round)), SIZE = round.slotSize, all = SIZE * 6;
const slots = x => Array.from({length: 6}, (_, i) => un(x).subarray(i * SIZE, (i + 1) * SIZE));
let sentRound, published;
await good(Z, 'send the same number of bytes with and without a message', async go => {
  const xs = [await go(put(0, [b64(message)])), await go(put(1, [])), await go(put(2, []))].map(a => a.contribution); sentRound = xs;
  need(xs.every(x => un(x).length === SIZE * 2 + 48), 'a contribution has another size');
  const mine = un(xs[0]), inner = R.unseal(un(keys[0]), 'ingress', mine.subarray(0, 32), header(round), mine.subarray(32)), p = [0, 1].map(i => inner.subarray(i * SIZE, (i + 1) * SIZE)).map(s => R.unseal(un(channel), 'slot', s.subarray(0, 32), header(round), s.subarray(32)));
  need(p.some(x => x.readUInt32BE(0) === 9000 && x.subarray(4, 9004).equals(message)) && p.some(x => x.every(y => y === 0)), 'the message or the filler is wrong');
});
const sentAll = () => { if (!sentRound) throw results.at(-1).missing || results.some(r => r.missing === Z) ? new NotBuilt(Z) : new Error('sending must work first'); return sentRound; };
await good(Z, 'mix the slots in a new order each time', async go => {
  const orders_ = new Set(), given = sentAll().flatMap((c, i) => { const x = un(c), y = R.unseal(un(keys[i]), 'ingress', x.subarray(0, 32), header(round), x.subarray(32)); return [y.subarray(0, SIZE), y.subarray(SIZE)].map(s => hex(s.subarray(0, 32))); });
  for (let i = 0; i < 4; i++) { const x = (await go(mix(sentAll()))).publication, y = un(x); need(y.length === all + 4627, 'the publication has another size'); R.verify(un(K.relay.signingKey), 'round', cat(header(round), y.subarray(0, all)), y.subarray(all)); const o = slots(x).map(s => given.indexOf(hex(s.subarray(0, 32)))); need([...o].sort().join() === '0,1,2,3,4,5', 'a slot is missing'); orders_.add(o.join()); published = x; }
  need(orders_.size > 1 && !orders_.has('0,1,2,3,4,5') || orders_.size > 2, 'the order shows who sent what');
});
await good(Z, 'hide that a contribution is missing or damaged', async go => {
  for (const x of [null, flip(sentAll()[1], 99), b64(randomBytes(100))]) { const a = await go(mix([sentAll()[0], x, sentAll()[2]])); need(un(a.publication).length === all + 4627, 'the size shows it'); need((await go(read(a.publication))).messages.length === 1, 'the message of another member was lost'); }
});
await good(Z, 'find the message among the filler', async go => { need((await go(read(published))).messages.join() === b64(message), 'the message is missing'); need((await go(read(published, {channelKeys: [b64(randomBytes(32))]}))).messages.length === 0, 'someone else can read it'); });
for (const [name, q] of [['a changed publication', () => read(flip(published, 5))], ['another relay', () => read(published, {relayKey: K.friend.signingKey})], ['the publication of another round', () => read(published, {round: '8'})], ['a message that does not fit', put(0, [b64(randomBytes(SIZE))])],
  ['more messages than slots', put(0, Array(3).fill(b64(message)))], ['a slot size that is not listed', put(0, [], {slotSize: 20000})], ['a group of one', put(0, [], {members: 1})]]) await bad(Z, name, q);

// ---------------------------------------------------------------- Cards and letters
group = 'letters';
const CARD = 'reading a card', LETTER = 'reading a letter', DATA = f.sharing, fields = (...xs) => new Map(xs), posted = 29800000n, late = posted * 60n;
const scanned = id => b64(R.encode([3n, un(id)])), card = more => ({op: 'read-card', card: DATA.card, code: scanned(DATA.friend.id), ...more});
// Two people: Sam's vault has Ann on its list. Letters go both ways.
const SEND = 'sending letters', TAKE = 'taking letters', mail = {...state, accepted: {tip: f.accepted, record: f.acceptedRecord}, tip: DATA.vault.tip, boxes: {...f.store, ...Object.fromEntries(DATA.vault.boxes.map(x => [hex(sha384(un(x))), x]))}, now: String(posted)};
const annIs = {id: un(DATA.friend.id), kemKey: un(DATA.friend.kemKey), kemSeed: un(DATA.friend.kemSeed)}, home = open(mail), month = String(late + 86400n);
const line = (v, field, id) => v.sharing.get(field).filter(x => same(x.get(2), annIs.id) && same(x.get(4), id));
// Only the named fields of the sharing box may change, and the log names the person.
function mailed(from, a, action, allowed, person = annIs.id) {
  need(a.boxes && a.tip, 'the answer needs the save: boxes and tip'); for (const [k, x] of Object.entries(a.boxes)) need(hex(sha384(un(x))) === k, 'a box is not named by its digest');
  const next = {...from, tip: a.tip, boxes: {...from.boxes, ...a.boxes}}, was = open(from), v = open(next); need(v.at.number === was.at.number + 1n, 'the tip does not title the next entry');
  need(v.sharing, 'the list of people is gone'); for (const k of [1, 2, 3, 4, 5, 6]) need(allowed.includes(k) || same(R.encode(v.sharing.get(k)), R.encode(was.sharing.get(k))), `field ${k} of the sharing box changed`);
  const id = un(laptop.id), [, n, d] = v.cover.get(6).find(x => same(x[0], id)), page = R.readLog(R.kdf(un(from.root), 'activity', vault, 32), vault, id, un(laptop.signingKey), n, d, x => un(next.boxes[hex(x)])).at(-1);
  need(page.get(5).some(e => e[1] === action && same(e[3], person)), 'the activity log does not show it with the person'); return [next, v, was];
}
const post = (item, more) => ({op: 'send-letter', ...mail, person: DATA.friend.id, item, kind: 'item', expires: month, ...more});
// Ann reads what Sam sent, with only Sam on her list.
function annReads(a, was, item, kind) {
  const p = un(a.parcel); need([32768, 131072].includes(p.length), 'the parcel has another size');
  const l = R.readLetter(p, annIs, new Map([[2, [fields([1, un(DATA.me.id)], [3, un(DATA.me.signingKey)], [6, 1n])]], [5, []]]), late), s = l.statement;
  need(s.get(6) === kind && same(s.get(7), un(item)) && s.get(4) === was.control.get(9), 'the kind, item or number is wrong'); return l;
}
// The version that the book names for an item.
function versionOf(s, v, id) { for (const l of v.cover.get(3)) if (!l.has(4)) { const k = R.kdf(R.kdf(un(s.root), 'locker', cat(vault, l.get(1)), 32), 'book', cat(vault, l.get(1)), 32), e = R.openBox(R.KIND.book, k, vault, l.get(1), l.get(3)[1], un(s.boxes[hex(l.get(3)[0])])).get(2).find(e => same(e.get(1), id)); if (e) return e.get(5)[1]; } }
let mailNow = mail; const door = ID('Example bank'), db = ID('Orders database');
await good(SEND, 'send an item to a person and list it', async go => {
  const a = await go(post(db)), [next, v, was] = mailed(mail, a, 7n, [4]), l = annReads(a, was, db, 1n), [x, ...more] = line(v, 4, un(db)), it = v.items.get('Orders database');
  need(l.statement.get(8) === 'Orders database' && same(R.encode(l.item), R.encode(it)), 'another item or title arrived'); need(x && !more.length && x.get(5) === l.statement.get(4) && x.get(7) === 1n, 'the share is not listed'); need(v.control.get(9) === was.control.get(9) + 1n, 'the number was not used up in the save'); mailNow = next;
});
await good(SEND, 'send a newer version on the same line', async go => {
  const a = await go(post(door, mailNow)), [next, v, was] = mailed(mailNow, a, 7n, [4]); annReads(a, was, door, 1n); const xs = line(v, 4, un(door));
  need(xs.length === 1 && same(xs[0].get(1), line(was, 4, un(door))[0].get(1)) && xs[0].get(5) === was.control.get(9), 'the share must stay one line with the new number'); mailNow = next;
});
await good(SEND, 'end a share', async go => {
  const a = await go(post(door, {...mailNow, kind: 'ended'})), [next, v, was] = mailed(mailNow, a, 10n, [4]); annReads(a, was, door, 2n);
  need(line(v, 4, un(door))[0]?.get(7) === 2n && v.items.size === was.items.size, 'the share must be listed as ended, and nothing deleted'); mailNow = next;
});
await good(SEND, 'an ordinary save keeps the people and shares', async () => { const [, v] = saved(mail, await send(S, {...toFriend, ...mail, expires: month}), 7n); need(v.sharing && same(R.encode(v.sharing), R.encode(home.sharing)), 'the sharing box changed or is gone'); });
await bad(SEND, 'send to a person who is not on the list', post(db, {person: DATA.stranger.id}));
await bad(SEND, 'send a letter that is valid for more than 30 days', post(db, {expires: String(late + 31n * 86400n)}));
await bad(SEND, 'send a letter that has expired', post(db, {expires: String(late - 1n)}));
await bad(SEND, 'send a key handle', post(ID('Release signing')));
await bad(SEND, 'end a share that does not exist', post(db, {kind: 'ended'}));
await bad(SEND, 'send from a removed device', post(db, {device: f.writers.removed}));
const personal = b64(open(mail).cover.get(3).find(l => !l.has(4)).get(1)), takeOne = (parcel, more) => ({op: 'take-letter', ...mail, parcel, locker: personal, ...more}), P2 = DATA.replies;
const decided = (a, want) => need(a.decision === want, `the decision is ${a.decision}, not ${want}`), valuesOf = (i, st) => i.get(5).filter(v => v[0] === st).map(v => v[3].toString());
const others = (v, was, exceptID) => {
  for (const [name, item] of was.items) {
    if (b64(item.get(1)) === exceptID) continue;
    const after = v.items.byId(item.get(1).toString('hex'));
    need(after?.name === name && same(R.encode(after.item), R.encode(item)), 'another item changed');
  }
};
let taken = mail;
await good(TAKE, 'apply a newer version and keep the old password', async go => {
  const a = await go(takeOne(P2.newer)); decided(a, 'apply'); const [next, v, was] = mailed(mail, a, 10n, [5]), i = v.items.get('Orders database'), x = v.sharing.get(5)[0]; others(v, was, db);
  need(i && b64(i.get(1)) === db && valuesOf(i, 2n).includes('synthetic-db-3'), 'the new password is not there'); need(valuesOf(i, 3n).includes('synthetic-db-2'), 'the old password is gone');
  need(v.sharing.get(5).length === 1 && x.get(5) === 7n && x.get(6) === 1n && x.get(8) === versionOf(next, v, un(db)), 'the number or version in the list is wrong'); taken = next;
});
await good(TAKE, 'ask before a password moves to another website', async go => { const a = await go(takeOne(P2.moved)); decided(a, 'ask'); need(!a.boxes && !a.tip, 'it saved before the person answered'); });
await good(TAKE, 'ask about a new item, then accept it', async go => {
  const w = await go(takeOne(P2.another)); decided(w, 'ask'); need(!w.boxes && !w.tip, 'it saved before the person answered');
  const [next, v, was] = mailed(mail, await go(takeOne(P2.another, {answer: 'accept'})), 10n, [5]), i = v.items.get('Office door'); others(v, was); need(i && v.items.size === was.items.size + 1 && valuesOf(i, 2n).includes('synthetic-door-1'), 'the item is not there');
  const x = v.sharing.get(5).find(y => same(y.get(7) ?? Buffer.alloc(0), i.get(1))); need(x && !same(x.get(4), i.get(1)) && x.get(6) === 1n && x.get(8) === versionOf(next, v, i.get(1)), 'it needs its own new ID and a line in the list');
});
await good(TAKE, 'decline a new item', async go => { const [, v, was] = mailed(mail, await go(takeOne(P2.another, {answer: 'decline'})), 10n, [5]); others(v, was); need(v.items.size === was.items.size && v.sharing.get(5).some(x => x.get(6) === 3n && !x.has(7)), 'it must be listed as declined, and not saved'); });
await good(TAKE, 'end a share and keep the item', async go => { const a = await go(takeOne(P2.ended)); decided(a, 'end'); const [, v, was] = mailed(mail, a, 10n, [5]); others(v, was); need(v.items.size === was.items.size && v.sharing.get(5)[0].get(6) === 2n, 'the item must stay and the share must be listed as ended'); });
let stale;
await good(TAKE, 'stop trusting old keys', async go => { const a = await go(takeOne(P2.keysChanged)); decided(a, 'recheck'); const [next, v] = mailed(mail, a, 10n, [2]); need(v.sharing.get(2)[0].get(6) === 2n, 'the person must be checked again'); stale = next; });
await bad(TAKE, 'the same letter again', () => { need(taken !== mail, 'needs the first test'); return takeOne(P2.newer, taken); });
await bad(TAKE, 'a letter signed with keys that were replaced', () => { need(stale, 'needs the test before'); return takeOne(P2.newer, stale); });
await bad(SEND, 'send to a person whose keys changed', () => { need(stale, 'needs the test before'); return post(db, stale); });
await good('a new sharing identity', 'replace it when a device is shut out', async go => {
  const a = await go({op: 'change', ...mail, change: {do: 'rotate', keep: [laptop.id], credential: b64(R.keyDigest(un(K.newRecovery.signingKey)))}, keys: {owner: K.owner, recovery: K.recovery}}), root = un(a.root), boxes = {...mail.boxes, ...a.boxes}, next = {root: un(mail.root), vault, store: boxes, tip: un(a.tip), accepted: {tip: un(mail.tip), record: home.at.raw}};
  const v = R.readVault({root, vault, store: boxes, at: R.follow({...next, newRoot: root}), extra: un(f.extraSecret)}), s = v.sharing, was = home.sharing; need(s, 'the list of people is gone');
  need(!same(s.get(1).get(1), was.get(1).get(1)) && !same(s.get(1).get(2), was.get(1).get(2)), 'the device that was shut out still knows the identity'); need(!s.get(3).length && !s.get(2).some(p => p.has(8)), 'the old cards and drops must go');
  need([4, 5, 6].every(k => same(R.encode(s.get(k)), R.encode(was.get(k)))) && s.get(2).length === was.get(2).length && s.get(2).every((p, i) => [1, 2, 3, 4, 5, 6, 7].every(k => same(R.encode(p.get(k)), R.encode(was.get(2)[i].get(k))))), 'people or shares were lost');
  need(a.parcels?.length === 1 && a.parcels[0].person === DATA.friend.id, 'the answer needs parcels: one letter for each person'); const l = R.readLetter(un(a.parcels[0].parcel), annIs, new Map([[2, [fields([1, un(DATA.me.id)], [3, un(DATA.me.signingKey)], [6, 1n])]], [5, []]]), late);
  need(l.statement.get(6) === 3n && l.statement.get(4) === home.control.get(9) && v.control.get(9) === home.control.get(9) + 1n, 'the letter has the wrong kind or number');
});
await good(CARD, 'read the card of the person whose code was scanned', async go => { const a = await go(card()); need(a.name === 'Ann' && a.person === DATA.friend.id, 'the wrong name or person'); });
for (const [title, more] of [['a card that was swapped on the way', {card: DATA.cardSwapped}], ['a card signed by someone else', {card: DATA.cardSignedByOther}], ['a card with the code for a device', {code: b64(R.encode([1n, un(DATA.friend.id), Buffer.alloc(32)]))}]]) await bad(CARD, title, card(more));
const sender = (st = 1n) => fields([1, un(DATA.me.id)], [2, 'Sam'], [3, un(DATA.me.signingKey)], [4, un(DATA.me.kemKey)], [5, minute], [6, st]);
const heard = (number, st = 1n) => fields([1, Buffer.alloc(32, 7)], [2, un(DATA.me.id)], [3, vault], [4, un(f.expected.itemID)], [5, number], [6, st], ...st === 3n ? [] : [[7, Buffer.alloc(32, 8)], [8, 4n]]);
const mine = {version: '4', kind: 1, destinations: ['bank.example']}, who = DATA.friend;
const letter = (parcel, received, {people = [sender()], current = received && received.get(6) !== 3n ? mine : undefined, ...more} = {}) => ({op: 'read-letter', parcel, identity: who, now: String(late), sharing: b64(R.encode(fields([2, people], [3, []], [4, []], [5, received ? [received] : []], [6, []]))), ...current && {current}, ...more});
const does = (title, q, want, more = () => true) => good(LETTER, title, async go => { const a = await go(q); need(a.decision === want, `the decision is ${a.decision}, not ${want}`); need(more(a), 'the item or name is wrong'); });
const bank = a => a.name === 'Example bank' && a.from === DATA.me.id && a.values?.some(v => v.label === 'Password' && v.value === b64(f.expected.password));
await does('ask about a new item', letter(DATA.item), 'ask', bank);
await does('apply a newer version of an accepted item', letter(DATA.item, heard(6n)), 'apply', bank);
for (const [title, current] of [['the person changed the item too', {...mine, version: '5'}], ['the website is another one', {...mine, destinations: ['other.example']}], ['the kind is another one', {...mine, kind: 4}]]) await does('ask if ' + title, letter(DATA.item, heard(6n), {current}), 'ask');
await does('ask again after the share had ended', letter(DATA.item, heard(6n, 2n)), 'ask'); await does('ask again after the person had declined', letter(DATA.item, heard(6n, 3n)), 'ask');
await does('end a share', letter(DATA.ended, heard(7n)), 'end'); await does('notice that the keys changed', letter(DATA.keysChanged), 'recheck');
for (const x of DATA.lettersRefused) await bad(LETTER, x.name, letter(x.parcel));
for (const [title, q] of [['the same letter again', letter(DATA.item, heard(7n))], ['an older version that arrives late', letter(DATA.item, heard(8n))], ['a repeat after the share ended', letter(DATA.item, heard(8n, 2n))], ['a repeat after it was declined', letter(DATA.item, heard(7n, 3n))], ['a person whose keys changed', letter(DATA.item, undefined, {people: [sender(2n)]})],
  ['a blocked person', letter(DATA.item, undefined, {people: [sender(3n)]})], ['a person who is not listed', letter(DATA.item, undefined, {people: []})], ['a letter that expired while it waited', letter(DATA.item, undefined, {now: String(late + 3601n)})], ['a letter for someone else', letter(DATA.item, undefined, {identity: DATA.stranger})], ['an altered parcel', letter(flip(DATA.item, 5000))], ['a parcel that was cut short', letter(b64(un(DATA.item).subarray(0, 20000)))]]) await bad(LETTER, title, q);

finish('Features, ' + only.join(', '), results, [
  'Each request ran alone. The screens, the waiting, the warnings to the owner and the real clocks were not tested. Check them by hand.',
  'Not tested: importing and exporting passkeys, real websites, QR codes, how messages travel, the timing of the activity mode, and a member who sends a badly padded slot in a round.',
  'Passing does NOT mean that the program is secure. Use made-up data only until a person who knows security has reviewed it.'], data);
