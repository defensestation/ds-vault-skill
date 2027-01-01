// Tests a service's own side of format/services.md: the program that asks a
// host. The tester plays the host over a local socket, honest and dishonest.
//   node test-caller.mjs [--data format.json] -- <program> [arguments]
// Needs OpenSSL 3.5 or newer. Set OPENSSL to choose the binary.
import {spawn} from 'node:child_process';
import {randomBytes} from 'node:crypto';
import {mkdtempSync, readFileSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {NotBuilt, b64, findData, finish, loadReader, need, options, suite} from './common.mjs';
import {StandIn} from './stand-in-host.mjs';

const {flags, command} = options(process.argv.slice(2));
if (!command.length) { console.error('usage: node test-caller.mjs [--data format.json] -- <program> [arguments]'); process.exit(2); }
const data = findData(flags.data), R = await loadReader(data), {test, results} = suite(), work = mkdtempSync(join(tmpdir(), 'dsv-')), url = x => Buffer.from(x).toString('base64url');
const item = url(randomBytes(32)), WORDS = ['Made-up-word-1', 'Made-up-word-2'], running = new Set(); let count = 0;
process.on('exit', () => { for (const c of running) c.kill(); });

class Caller {
  constructor() { this.heard = []; this.waiting = []; this.err = ''; this.now = 1788000000; }
  async begin(host) {
    this.host = host; this.p = spawn(command[0], command.slice(1), {stdio: ['pipe', 'pipe', 'pipe']}); running.add(this); let text = ''; this.p.stdin.on('error', () => {}); this.p.on('error', e => { this.err += e.message; }); this.p.stderr.on('data', x => { this.err += x; }); this.closed = new Promise(done => this.p.on('close', done));
    this.p.stdout.on('data', x => { text += x; for (let i; (i = text.indexOf('\n')) >= 0; text = text.slice(i + 1)) { let v; try { v = JSON.parse(text.slice(0, i)); } catch { v = {bad: true}; } this.waiting.length ? this.waiting.shift()(v) : this.heard.push(v); } });
    const a = await this.tell({start: {socket: host.path, connection: b64(host.c.id), key: b64(host.c.key), now: String(this.now)}}); if (a.unsupported) throw new NotBuilt('asking a host'); need(a.ready === true, 'the program did not start'); return this;
  }
  tell(line) { this.p.stdin.write(JSON.stringify(line) + '\n'); return this.heard.length ? this.heard.shift() : new Promise((done, fail) => { const t = setTimeout(() => fail(new Error('no answer in time')), 30000); this.waiting.push(v => { clearTimeout(t); v?.bad ? fail(new Error('a line is not one JSON object')) : done(v); }); this.closed.then(() => { clearTimeout(t); fail(new Error('the program stopped: ' + this.err.slice(-200))); }); }); }
  async time(seconds) { this.now += seconds; need((await this.tell({now: String(this.now)})).ok === true, 'no answer to the new time'); }
  kill() { running.delete(this); try { this.p.kill('SIGKILL'); } catch { /* stopped already */ } }
}
let word = WORDS[0], revision = 1; const reply = more => q => q.op === 'get' ? {ok: true, revision: String(revision), fresh: 60, values: [{label: 'User name', type: 2, value: url('robot')}, {label: 'Password', type: 1, value: url(word)}], ...more} : {ok: true, key: url('k'), algorithm: 'Ed25519', signature: url('made up')};
const run = f => async () => {
  const host = new StandIn(R, randomBytes(20), join(work, String(count++))); await host.listen(); host.answer = reply(); word = WORDS[0]; revision = 1; const c = new Caller();
  try { await c.begin(host); await f(c, host); need(!host.problems.length || host.expected, 'a message breaks the format: ' + host.problems[0]); need(!WORDS.some(w => c.err.includes(w)) && !c.err.includes(b64(host.c.key)), 'a secret appeared in the error output'); } finally { c.kill(); host.close(); }
};
const password = a => { need(a.values, `no values: ${a.refused ?? 'nothing'}`); return Buffer.from(a.values.Password, 'base64').toString(); }, gets = h => h.asked.filter(q => q.op === 'get').length, sign = {request: {op: 'sign', item, message: url('release 1')}}, times = (h, op) => h.asked.filter(q => q.op === op).length;
let works = false; const after = (name, f) => test(name, run(async (c, h) => { need(works, 'getting a password must work first'); await f(c, h); }));

await test('get a password', run(async (c, h) => { need(password(await c.tell({get: item})) === WORDS[0], 'the wrong password'); const q = h.asked.find(q => q.op === 'get'); need(Object.keys(q).sort().join() === 'item,op' && q.item === item, 'the request holds something else'); works = true; }));
await after('send a request and give the answer back', async c => { const a = await c.tell(sign); need(a.answer?.ok === true && a.answer.signature === url('made up'), 'the answer did not arrive'); });
await after('never reuse a password past its original lifetime', async (c, h) => {
  need(password(await c.tell({get: item})) === WORDS[0], 'wrong initial password');
  await c.time(59);
  need(password(await c.tell({get: item})) === WORDS[0], 'wrong current password');
  const reads = gets(h);
  need(reads === 1 || reads === 2, 'unexpected number of get requests');
  word = WORDS[1]; revision = 2;
  // A caller that fetched again at t=59 has a new lifetime. A cache hit
  // cannot renew the original lifetime without fetching from the host.
  await c.time(reads === 1 ? 1 : 60);
  need(password(await c.tell({get: item})) === WORDS[1], 'it used the old password for too long');
});
await after('honor a shorter owner-selected cache lifetime', async (c, h) => {
  h.answer = reply({fresh: 15});
  password(await c.tell({get: item}));
  word = WORDS[1]; revision = 2;
  await c.time(15);
  need(password(await c.tell({get: item})) === WORDS[1], 'it ignored the shorter lifetime');
});
await after('never keep a password for more than an hour', async (c, h) => { h.answer = reply({fresh: 999999}); password(await c.tell({get: item})); word = WORDS[1]; await c.time(3600); need(password(await c.tell({get: item})) === WORDS[1], 'it trusts any number that the host gives'); });
await after('ask again once after a login failed', async (c, h) => { password(await c.tell({get: item})); word = WORDS[1]; revision = 2; need(password(await c.tell({get: item, failed: true})) === WORDS[1], 'it still has the old password'); need(gets(h) === 2, `it asked ${gets(h)} times, not twice`); });
await after('a new key and nonce for every session', async (c, h) => { password(await c.tell({get: item})); h.cut(); await new Promise(done => setTimeout(done, 200)); await c.time(60); password(await c.tell({get: item})); need(h.hellos.length === 2, 'it must open a new session after the old one ended'); const [a, b] = h.hellos; for (const [i, j] of [[24, 56], [56, 1624], [1624, 1656]]) need(!a.subarray(i, j).equals(b.subarray(i, j)), 'a nonce or key was used twice'); });
await after('a new session at least every hour', async (c, h) => { password(await c.tell({get: item})); await c.time(3601); password(await c.tell({get: item})); need(h.hellos.length === 2, 'the old session went on'); });
for (const [fault, name] of [['alter', 'an altered answer'], ['skip', 'an answer with another number'], ['mirror', 'an answer sealed with the wrong key'], ['dirty', 'an answer with something in its padding']]) await after('refuse ' + name, async (c, h) => { h.fault = fault; const a = await c.tell(sign); need(a.refused && !a.answer, 'it was accepted'); h.fault = null; need((await c.tell(sign)).answer?.ok === true, 'it does not work again afterwards'); need(h.hellos.length === 2, 'the session went on after a false answer'); });
await after('refuse an old answer sent again', async (c, h) => { password(await c.tell({get: item})); h.fault = 'again'; const a = await c.tell(sign); need(a.refused && !a.answer, 'it was accepted'); });
await after('tell nothing to a host without the key', async (c, h) => { h.cut(); await new Promise(done => setTimeout(done, 200)); h.fault = 'stranger'; await c.time(3601); const n = h.asked.length, a = await c.tell(sign); need(a.refused && !a.answer && h.asked.length === n, 'it accepted a stranger'); });
await after('a lost answer is unclear, and nothing is sent twice', async (c, h) => { for (const q of [sign, {request: {op: 'call', item, method: 'POST', url: 'https://a.example/', headers: [], body: ''}}, {request: {op: 'login', item}}]) { h.asked = []; h.fault = 'drop'; const a = await c.tell(q); need(a.refused === 'unclear', `it says ${a.refused ?? 'that it worked'}, not unclear`); h.fault = null; await new Promise(done => setTimeout(done, 300)); need(times(h, q.request.op) === 1, `it was sent ${times(h, q.request.op)} times`); } });
await after('accept a no', async (c, h) => { for (const why of ['denied', 'later', 'locked', 'ask', 'unclear', 'invalid']) { h.asked = []; h.answer = () => ({refused: why}); const a = await c.tell(sign); need(a.refused === why, 'the reason did not arrive'); await new Promise(done => setTimeout(done, 200)); need(times(h, 'sign') === 1, `it asked again by itself after ${why}`); } const b = await c.tell({get: item}); need(b.refused && !b.values, 'values without an answer'); });
await after('no password after the permission ended', async (c, h) => { password(await c.tell({get: item})); h.answer = () => ({refused: 'denied'}); await c.time(60); const a = await c.tell({get: item}); need(a.refused === 'denied' && !a.values, 'it went on with the old password'); });
rmSync(work, {recursive: true, force: true});
finish('Asking a host', results, [
  'Not tested: where the connection key is kept, a host on another machine over TLS, encryption of retained values in memory, and cleanup of plaintext copies.',
  'Passing does NOT mean that the program is secure. Use made-up data only until a person who knows security has reviewed it.'], data);
