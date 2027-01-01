// Runs the apps of two people, who share passwords through a mail server that
// loses connections, stops, repeats letters and swaps their order.
//   node test-share.mjs [--data format.json] -- <program> [arguments]
// Needs OpenSSL 3.5 or newer. Set OPENSSL to choose the binary.
import {chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync} from 'node:fs';
import {createServer} from 'node:http';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {randomBytes} from 'node:crypto';
import {NotBuilt, ask, b64, findData, finish, loadReader, need, options, sha384, suite, un} from './common.mjs';

const {flags, command} = options(process.argv.slice(2));
if (!command.length) { console.error('usage: node test-share.mjs [--data format.json] -- <program> [arguments]'); process.exit(2); }
const data = findData(flags.data), R = await loadReader(data), {test, results} = suite(), hex = x => x.toString('hex'), work = mkdtempSync(join(tmpdir(), 'vault-share-')), secrets = [];
let now = Math.floor(Date.now() / 1000), count = 0;

// The mail server: drops, one login for each person, and faults on request.
const drops = new Map(), logins = new Map(), wrong = []; let fault = null, onPut = null;
const server = createServer((q, a) => {
  const xs = []; q.on('error', () => {}); q.on('data', x => xs.push(x)); q.on('end', async () => {
    const body = Buffer.concat(xs), token = q.headers.authorization?.replace('Bearer ', '') ?? '', who = logins.get(token), m = /^\/drops\/([0-9a-f]{64})(?:\/([0-9a-f]{96}))?$/.exec(q.url), say = (n, x) => a.writeHead(n, {'Content-Length': x?.length ?? 0}).end(x);
    if (!m) { wrong.push(`${q.method} ${q.url.slice(0, 30)}`); return say(404); } const [, id, name] = m, d = drops.get(id);
    if (!who && q.method === 'PUT' && name) {
      if (fault === 'down') return a.destroy(); const secret = Buffer.from(token, 'base64url'); if (!d || !R.hash('drop', secret).equals(d.proof)) { wrong.push('a wrong drop token'); return say(401); }
      if (hex(sha384(body)) !== name || ![32768, 131072].includes(body.length)) { wrong.push('a parcel with a wrong name or size'); return say(422); }
      if (onPut) await onPut(); d.parcels.set(name, body); d.all.set(name, body); if (fault === 'lose') { fault = null; return a.destroy(); } return say(204);
    }
    if (!who) { wrong.push(`${q.method} without a login`); return say(401); }
    if (q.method === 'PUT' && !name) { if (d && d.owner !== who) return say(404); drops.set(id, {owner: who, proof: body, parcels: d?.parcels ?? new Map(), all: d?.all ?? new Map()}); return say(204); }
    if (!d || d.owner !== who) { wrong.push(`${q.method} on another person's drop`); return say(404); }
    if (q.method === 'GET') { if (!name) return say(200, Buffer.concat([...d.parcels.keys()].map(x => Buffer.from(x, 'hex')))); return d.parcels.has(name) ? say(200, d.parcels.get(name)) : say(404); }
    if (q.method === 'DELETE') { name ? d.parcels.delete(name) : drops.delete(id); return say(204); } say(405);
  });
});
await new Promise(f => server.listen(0, '127.0.0.1', f)); const address = 'http://127.0.0.1:' + server.address().port;

class Device {
  constructor(name, storage) {
    Object.assign(this, {name, storage: storage ?? join(work, 'storage of ' + name), dir: join(work, String(++count)), password: 'made-up password of ' + name, deviceSecret: b64(randomBytes(32)), login: randomBytes(32).toString('base64url')});
    for (const x of [join(this.dir, 'state'), join(this.dir, 'cache'), this.storage]) mkdirSync(x, {recursive: true}); logins.set(this.login, name); secrets.push(this.password, this.deviceSecret, this.login);
  }
  request(steps) { now += 60; return {op: 'app', state: join(this.dir, 'state'), cache: join(this.dir, 'cache'), storage: this.storage, password: this.password, deviceSecret: this.deviceSecret, now: String(now), steps}; }
  async run(...steps) {
    const all = ['create', 'join', 'continue'].includes(steps[0].do) && !this.keys ? steps : [{do: 'unlock'}, ...steps], a = await ask(command, this.request(all), {timeout: 240000, secrets}); need(Array.isArray(a.results) && a.results.length === all.length, 'the answer needs one result for each step');
    for (const r of a.results) if (r.unsupported === true) throw new NotBuilt('sharing between two apps'); return a.results.slice(all.length - steps.length);
  }
  async do(...steps) { const rs = await this.run(...steps); for (const r of rs) need(r.ok, 'failed: ' + String(r.why ?? 'no reason given').slice(0, 160)); return rs.at(-1); }
  register() { const d = join(this.storage, 'vaults-1'); return readFileSync(join(d, readdirSync(d).find(x => /^[0-9a-f]{64}$/.test(x)), 'register')); }
  async see(name) { return (await this.do({do: 'show', name, times: 1})).password; }
  async start() { const [shown] = await this.run({do: 'create'}, {do: 'finish', typed: 'right'}); need(shown.ok, 'a new vault is needed first'); this.keys = shown.keys; }
}
const add = (name, password = 'Made-up-' + name) => ({do: 'add', name, host: name + '.example', username: 'sam', password}), edit = (name, password) => ({do: 'edit', name, set: {password}});
const A = new Device('Anna'), B = new Device('Ben'), E = new Device('Eve'), viaServer = d => ({type: 3, address, login: d.login});
const card = (d, drop) => d.do({do: 'card', name: d.name, drop: drop.type === 1 ? drop : {type: drop.type, address: drop.address}, ...drop.login && {login: drop.login}});
async function meet(x, y, drop = viaServer) { const a = await card(x, drop(x)), b = await card(y, drop(y)); await x.do({do: 'add-person', card: b.card, code: b.code}); await y.do({do: 'add-person', card: a.card, code: a.code}); return [a, b]; }
const share = (d, name, person) => d.do({do: 'share', name, person}), check = async d => { const r = await d.do({do: 'check'}); need(Array.isArray(r.letters) && r.letters.every(l => ['ask', 'apply', 'end', 'recheck'].includes(l.decision)), 'check must answer letters with their decisions'); return r.letters; };
const boxOf = d => [...drops.values()].filter(x => x.owner === d.name), waiting = d => boxOf(d).reduce((n, x) => n + x.parcels.size, 0), only = (xs, ...want) => need(xs.length === want.length && want.every((w, i) => Object.entries(w).every(([k, v]) => xs[i][k] === v)), 'the letters are ' + JSON.stringify(xs.map(x => [x.from, x.name, x.decision])) + ', not ' + JSON.stringify(want.map(w => [w.from, w.name, w.decision])));

let met = false, friends = false;
await test('two people check each other once', async () => { await A.start(); await B.start(); await E.start(); await meet(A, B); met = true; const {people} = await A.do({do: 'people'}); need(people.length === 1 && people[0].name === 'Ben' && people[0].trusted === true, 'Ben is not on the list'); });
const step = (ready, f) => async () => { if (!ready()) { if (results.some(r => r.missing)) throw new NotBuilt('sharing between two apps'); throw new Error('an earlier test must work first'); } await f(); };
await test('refuse a card that does not fit the scanned code', step(() => met, async () => { const e = await card(E, viaServer(E)), b = await card(B, viaServer(B)); const [r] = await A.run({do: 'add-person', card: e.card, code: b.code}); need(r.ok === false, 'it was accepted'); need((await A.do({do: 'people'})).people.length === 1, 'a stranger is on the list'); }));
await test('share a password, and save it only after a yes', step(() => met, async () => {
  await A.do(add('bank')); const before = A.register(); let early = false; onPut = () => { early ||= A.register().equals(before); }; const r = await share(A, 'bank', 'Ben'); onPut = null; need(r.waiting === false && waiting(B) === 1, 'the parcel is not in the drop'); need(!early, 'the letter was sent before the vault was saved');
  const was = B.register(), ls = await check(B); only(ls, {from: 'Anna', name: 'bank', decision: 'ask'}); need(B.register().equals(was), 'it saved before Ben answered'); only(await check(B), {decision: 'ask'}); await B.do({do: 'answer', id: ls[0].id, accept: true}); need(await B.see('bank') === 'Made-up-bank', 'Ben has another password'); need(waiting(B) === 0, 'the parcel is still in the drop'); only(await check(B));
  const {people} = await A.do({do: 'people'}); need(people[0].has.includes('bank'), 'Anna can not see what Ben has'); friends = true;
}));
const both = f => step(() => friends, f);
await test('a new password arrives by itself', both(async () => { await A.do(edit('bank', 'Made-up-bank-2')); await share(A, 'bank', 'Ben'); only(await check(B), {from: 'Anna', decision: 'apply'}); need(await B.see('bank') === 'Made-up-bank-2', 'Ben has the old password'); }));
await test('ask if Ben changed the password too', both(async () => { await A.do(add('mail')); await share(A, 'mail', 'Ben'); await B.do({do: 'answer', id: (await check(B))[0].id, accept: true}); await B.do(edit('mail', 'Bens-own')); await A.do(edit('mail', 'Annas-own')); await share(A, 'mail', 'Ben'); const [l] = await check(B); need(l?.decision === 'ask' && await B.see('mail') === 'Bens-own', 'it was changed without a question'); await B.do({do: 'answer', id: l.id, accept: false}); need(await B.see('mail') === 'Bens-own', 'no means no'); }));
await test('say no to a new item', both(async () => { await A.do(add('unwanted')); await share(A, 'unwanted', 'Ben'); const [l] = await check(B); await B.do({do: 'answer', id: l.id, accept: false}); only(await check(B)); need(!(await B.do({do: 'sync'})).items.includes('unwanted'), 'it was saved anyway'); }));
await test('the connection drops after the letter arrived', both(async () => { await A.do(edit('bank', 'Made-up-bank-3')); fault = 'lose'; await share(A, 'bank', 'Ben'); fault = null; const n = new Set([...boxOf(B)].flatMap(x => [...x.all.keys()])).size; await A.do({do: 'check'}); need(new Set([...boxOf(B)].flatMap(x => [...x.all.keys()])).size === n, 'send the same parcel again, not a new one'); only(await check(B), {decision: 'apply'}); only(await check(B)); need(await B.see('bank') === 'Made-up-bank-3', 'the wrong password'); }));
await test('the server is down, and the app starts again later', both(async () => { await A.do(edit('bank', 'Made-up-bank-4')); fault = 'down'; const r = await share(A, 'bank', 'Ben'); need(r.waiting === true, 'say in waiting that the letter was not sent'); fault = null; need((await A.do({do: 'check'})).waiting === false && waiting(B) === 1, 'it was never sent'); only(await check(B), {decision: 'apply'}); need(await B.see('bank') === 'Made-up-bank-4', 'the wrong password'); }));
// The store takes boxes and refuses to change the register.
async function stuck(x, f) {
  const d = join(x.storage, 'vaults-1'), vault = join(d, readdirSync(d).find(n => /^[0-9a-f]{64}$/.test(n)));
  chmodSync(join(vault, 'register'), 0o444); chmodSync(vault, 0o555); try { return await f(); } finally { chmodSync(vault, 0o755); chmodSync(join(vault, 'register'), 0o644); }
}
await test('keep a letter in the drop until it is saved', both(async () => {
  await A.do(edit('bank', 'Made-up-bank-4a')); await share(A, 'bank', 'Ben'); await stuck(B, () => B.run({do: 'check'})); need(waiting(B) === 1, 'the parcel is gone and nothing was saved'); only(await check(B), {decision: 'apply'}); need(await B.see('bank') === 'Made-up-bank-4a' && waiting(B) === 0, 'the letter was lost');
}));
await test('the save did not count, so the letter is never sent', both(async () => {
  const was = A.register(); await A.do(add('never')); need(!A.register().equals(was), 'saving must work first'); const before = A.register();
  const [r] = await stuck(A, () => A.run({do: 'share', name: 'never', person: 'Ben'}));
  need(A.register().equals(before) && !r.ok, 'the store refused the save, but the app says that it worked'); need(waiting(B) === 0, 'it was sent although nothing was saved'); await A.do({do: 'check'}); need(waiting(B) === 0, 'it was sent later although nothing was saved');
  await A.do(edit('bank', 'Made-up-bank-4b')); await share(A, 'bank', 'Ben'); need(waiting(B) === 1, 'the letter that was not saved went along with the next one'); only(await check(B), {decision: 'apply'}); need(await B.see('bank') === 'Made-up-bank-4b', 'the wrong password');
}));
await test('the app stops while it sends', both(async () => {
  await A.do(edit('bank', 'Made-up-bank-5')); let arrived; const seen = new Promise(f => { arrived = f; }); let first = true; onPut = () => { if (!first) return; first = false; arrived(); return new Promise(f => setTimeout(f, 3000)); };
  const stopped = await ask(command, A.request([{do: 'unlock'}, {do: 'share', name: 'bank', person: 'Ben'}]), {killWhen: seen, secrets}); need(stopped.killed, 'it never sent anything'); onPut = null; await new Promise(f => setTimeout(f, 3200));
  await A.do({do: 'check'}); only(await check(B), {decision: 'apply'}); need(await B.see('bank') === 'Made-up-bank-5', 'the letter was lost'); only(await check(B));
}));
await test('the server repeats old letters', both(async () => { for (const x of boxOf(B)) for (const [k, v] of x.all) x.parcels.set(k, v); need(waiting(B) > 3, 'nothing to repeat'); only(await check(B)); need(await B.see('bank') === 'Made-up-bank-5' && await B.see('mail') === 'Bens-own', 'an old letter changed something'); need(waiting(B) === 0, 'old parcels stay in the drop'); }));
await test('two updates arrive in the wrong order', both(async () => {
  const x = boxOf(B).find(x => x.all.size); await A.do(edit('bank', 'Made-up-bank-6')); await share(A, 'bank', 'Ben'); const first = [...x.parcels]; x.parcels.clear(); await A.do(edit('bank', 'Made-up-bank-7')); await share(A, 'bank', 'Ben'); only(await check(B), {decision: 'apply'}); for (const [k, v] of first) x.parcels.set(k, v); only(await check(B)); need(await B.see('bank') === 'Made-up-bank-7', 'the older password won');
}));
await test('rubbish in the drop stops nothing', both(async () => { for (const x of boxOf(B)) for (const n of [32768, 131072]) { const y = randomBytes(n); x.parcels.set(hex(sha384(y)), y); } await A.do(edit('bank', 'Made-up-bank-8')); await share(A, 'bank', 'Ben'); only(await check(B), {decision: 'apply'}); need(await B.see('bank') === 'Made-up-bank-8', 'the letter was missed'); }));
await test('someone who is not on the list gets no attention', both(async () => { const e = await card(E, viaServer(E)), b = await card(B, viaServer(B)); await E.do({do: 'add-person', card: b.card, code: b.code}, add('trick')); void e; await share(E, 'trick', 'Ben'); only(await check(B)); }));
await test('stop sharing, and keep the copy', both(async () => { await A.do({do: 'end-share', name: 'bank', person: 'Ben'}); only(await check(B), {from: 'Anna', decision: 'end'}); need(await B.see('bank') === 'Made-up-bank-8', 'the copy is gone'); need(!(await A.do({do: 'people'})).people[0].has.includes('bank'), 'it is still listed as shared'); await A.do(edit('bank', 'Made-up-bank-9')); await share(A, 'bank', 'Ben'); only(await check(B), {decision: 'ask'}); }));
await test('share through a common folder', step(() => met, async () => {
  const C = new Device('Cleo'), D = new Device('Dan'), folder = join(work, 'common folder'); mkdirSync(folder); await C.start(); await D.start(); await meet(C, D, () => ({type: 1, address: folder})); await C.do(add('wifi')); await share(C, 'wifi', 'Dan');
  const files = readdirSync(join(folder, 'drops'), {recursive: true}).filter(x => /[0-9a-f]{96}$/.test(x)); need(files.length === 1 && readFileSync(join(folder, 'drops', files[0])).length === 32768 && /^[0-9a-f]{64}.[0-9a-f]{96}$/.test(files[0]), 'the parcel is not where the format says'); const [l] = await check(D); await D.do({do: 'answer', id: l.id, accept: true}); need(await D.see('wifi') === 'Made-up-wifi' && !existsSync(join(folder, 'drops', files[0])), 'it did not arrive, or the parcel is still there');
}));
await test('a stolen device: tell everyone, and trust nothing from it', both(async () => {
  const A2 = new Device('Anna phone', A.storage); let [r] = await A2.run({do: 'join', name: A2.name}), mine = true, first = true; for (let i = 0; i < 12 && !r.done; i++) { [r] = mine ? await A.run(first ? {do: 'add-device', message: r.message, keys: A.keys} : {do: 'continue', message: r.message}) : await A2.run({do: 'continue', message: r.message}); need(r.ok, 'adding a second device must work: ' + r.why); if (mine) first = false; else if (r.done) break; if (mine) r.done = false; mine = !mine; }
  need((await A2.do({do: 'people'})).people.length === 1, 'the second device does not know Ben'); const stolen = join(work, 'stolen'); cpSync(A.storage, stolen, {recursive: true}); const [shown] = await A.run({do: 'remove-device', name: A2.name, keys: A.keys}, {do: 'finish', typed: 'right'}); need(shown.ok, 'shutting it out failed: ' + shown.why); await A.do({do: 'check'});
  const ls = await check(B); need(ls.some(l => l.from === 'Anna' && l.decision === 'recheck'), 'Ben was not told'); need((await B.do({do: 'people'})).people.find(p => p.name === 'Anna').trusted === false, 'Ben still trusts the old keys'); const [no] = await B.run({do: 'share', name: 'mail', person: 'Anna'}); need(no.ok === false, 'Ben can still send to the old keys');
  A2.storage = stolen; await A2.run(edit('bank', 'From-the-thief'), {do: 'share', name: 'bank', person: 'Ben'}); only(await check(B)); await meet(A, B); await A.do(add('after')); await share(A, 'after', 'Ben'); only(await check(B), {from: 'Anna', name: 'after', decision: 'ask'});
}));
await test('ask the mail server only for what is allowed', step(() => met, async () => { need(!wrong.length, wrong.slice(0, 3).join('; ')); }));
await test('no secret in plain sight', step(() => met, () => { const forms = [...secrets, 'Made-up-bank', 'Made-up-mail', 'Bens-own'].flatMap(x => { const y = Buffer.from(x); return [y, Buffer.from(b64(y)), Buffer.from(hex(y))]; }), look = d => { for (const e of readdirSync(d, {withFileTypes: true})) { const p = join(d, e.name); if (e.isDirectory()) look(p); else if (e.isFile()) { const x = readFileSync(p); need(!forms.some(f => x.includes(f)), 'a secret is readable in ' + p.slice(work.length + 1)); } } }; look(work); }));
server.close(); server.closeAllConnections(); rmSync(work, {recursive: true, force: true});
finish('Sharing between two apps', results, [
  'The mail server was a stand-in on this computer. Not tested: your own server with TLS, a full drop, files that go with an item, and letters that wait for weeks.',
  'The screens were not tested. Look at them with two people: how they check each other, what "share" warns about, and how a stopped share is shown.',
  'Passing does NOT mean that the app is secure. Use made-up data only until a person who knows security has reviewed it.'], data);
