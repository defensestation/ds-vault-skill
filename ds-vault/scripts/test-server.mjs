// Tests a server that stores vaults, against "Hosted service" in section 12.
// It starts, stops and kills the server, and writes only made-up data.
//   node test-server.mjs [--rounds 10] -- <program> [arguments]
import {spawn} from 'node:child_process';
import {randomBytes} from 'node:crypto';
import {mkdtempSync, readFileSync, readdirSync, rmSync} from 'node:fs';
import {request} from 'node:http';
import {connect, createServer} from 'node:net';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {NotBuilt, finish, need, options, sha384, suite} from './common.mjs';

const {flags, command} = options(process.argv.slice(2)), rounds = Number(flags.rounds ?? 10), LARGEST = 16 * 1024 * 1024;
if (!command.length || !(rounds >= 3)) { console.error('usage: node test-server.mjs [--rounds 10] -- <program> [arguments]'); process.exit(2); }
const {test, results} = suite(), state = mkdtempSync(join(tmpdir(), 'vault-server-')), wait = ms => new Promise(f => setTimeout(f, ms));
const free = () => new Promise(f => { const s = createServer().listen(0, '127.0.0.1', () => { const {port} = s.address(); s.close(() => f(port)); }); });

const port = await free(), tokens = [];
let server, printed = '';
// Sends one line to the server's own input and waits for its answer.
function tell(line) {
  const p = server;
  return new Promise((done, fail) => {
    const timer = setTimeout(() => fail(new Error('the server did not answer its input')), 20000);
    p.answers.push(x => { clearTimeout(timer); x.ready || x.ok ? done(x) : fail(new Error('unexpected answer')); });
    p.stdin.write(JSON.stringify(line) + '\n');
  });
}
async function start() {
  const p = server = spawn(command[0], command.slice(1), {stdio: ['pipe', 'pipe', 'pipe'], detached: true});
  Object.assign(p, {answers: [], closed: new Promise(f => p.on('close', f))});
  p.on('error', e => { console.error('could not start the program: ' + e.message); process.exit(1); });
  p.stdin.on('error', () => {});
  p.stderr.on('data', x => { printed += x; });
  let text = ''; p.stdout.on('data', x => { printed += x; text += x; for (let i; (i = text.indexOf('\n')) >= 0; text = text.slice(i + 1)) { let v; try { v = JSON.parse(text.slice(0, i)); } catch { continue; } p.answers.shift()?.(v); } });
  await tell({state, port});
}
// Kills this server and everything it started, as a power cut would.
const kill = async () => { try { process.kill(-server.pid, 'SIGKILL'); } catch { /* it has stopped already */ } await server.closed; };
process.on('exit', () => { try { process.kill(-server.pid, 'SIGKILL'); } catch { /* it has stopped already */ } });

function call(method, path, {token, body, headers = {}} = {}) {
  return new Promise((done, fail) => {
    const r = request({host: '127.0.0.1', port, method, path, agent: false, timeout: 30000, headers: {...token && {Authorization: 'Bearer ' + token}, ...body && {'Content-Length': body.length}, ...headers}}, a => {
      const xs = []; a.on('data', x => xs.push(x)); a.on('error', fail);
      a.on('end', () => done({status: a.statusCode, headers: a.headers, body: Buffer.concat(xs)}));
    });
    r.on('timeout', () => r.destroy(new Error('no answer in time')));
    r.on('error', fail); r.end(body);
  });
}
const vault = () => randomBytes(32).toString('hex'), tip = n => { const x = randomBytes(56); x.writeBigUInt64BE(BigInt(n)); return x; };
const box = n => { const bytes = randomBytes(n); return {bytes, path: '/boxes/' + sha384(bytes).toString('hex')}; };
async function login(register = vault(), more) { const token = randomBytes(32).toString('base64url'); tokens.push(token); await tell({login: {token, register, ...more}}); return {token, register, path: '/registers/' + register}; }
const is = (a, ...want) => need(want.includes(a.status), `status ${a.status}, not ${want.join(' or ')}`);
const value = (a, slot, t) => { need(a.body.length === 64, `${a.body.length} bytes, not 64`); need(a.body.readBigUInt64BE(0) === BigInt(slot), 'wrong slot'); need(a.body.subarray(8).equals(t), 'wrong tip'); need(a.headers.etag === `"${slot}"`, 'the ETag must be the slot in quotes'); };
const put = (d, x) => call('PUT', x.path, {token: d.token, body: x.bytes}), get = (d, path) => call('GET', path, {token: d.token});
const create = (d, t) => call('PUT', d.path, {token: d.token, body: t, headers: {'If-None-Match': '*'}}), swap = (d, slot, t) => call('PUT', d.path, {token: d.token, body: t, headers: {'If-Match': `"${slot}"`}});

await start();
const a = await login(), a2 = await login(a.register), b = await login();

// Boxes.
for (const n of [4096, 1048576, LARGEST]) await test(`box of ${n} bytes comes back unchanged`, async () => { const x = box(n); is(await put(a, x), 200, 201, 204); const g = await get(a, x.path); is(g, 200); need(g.body.equals(x.bytes), 'other bytes came back'); });
await test('refuse a box above 16 MiB', async () => {
  const x = box(LARGEST + 1); let r; try { r = await put(a, x); } catch { /* the server may cut the connection */ }
  if (r) is(r, 413); is(await get(a, x.path), 404);
});
await test('refuse bytes that do not match their address', async () => {
  const x = box(4096), y = box(4096); is(await put(a, {path: x.path, bytes: y.bytes}), 422); is(await get(a, x.path), 404);
  is(await put(a, x), 200, 201, 204); is(await put(a, {path: x.path, bytes: y.bytes}), 422); need((await get(a, x.path)).body.equals(x.bytes), 'a good box was replaced');
});
await test('storing the same box again is harmless', async () => { const x = box(4096); for (let i = 0; i < 2; i++) is(await put(a, x), 200, 201, 204); need((await get(a, x.path)).body.equals(x.bytes), 'other bytes came back'); });
await test('a box that was cut off is never stored', async () => {
  const x = box(65536);
  await new Promise(done => { const s = connect(port, '127.0.0.1', () => { s.write(`PUT ${x.path} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer ${a.token}\r\nContent-Length: ${x.bytes.length}\r\n\r\n`); s.write(x.bytes.subarray(0, 30000)); setTimeout(() => s.destroy(), 100); }); s.on('close', done); s.on('error', () => {}); });
  await wait(200); is(await get(a, x.path), 404); is(await put(a, x), 200, 201, 204);
});
await test('remove a box, and only in the own vault', async () => {
  const x = box(4096); await put(a, x); await put(b, x); const r = await call('DELETE', x.path, {token: a.token});
  if ([404, 405, 501].includes(r.status)) { need((await get(a, x.path)).body.equals(x.bytes), 'the answer was no, but the box is gone'); throw new NotBuilt('removing boxes'); }
  is(r, 200, 204); is(await get(a, x.path), 404); need((await get(b, x.path)).body.equals(x.bytes), 'the box of another vault was removed');
});

// The register.
const t1 = tip(1), t2 = tip(2);
await test('create a register once, and swap it', async () => {
  is(await get(a, a.path), 404); is(await swap(a, 1, t1), 404); is(await get(a, a.path), 404);
  let r = await create(a, t1); is(r, 200, 201); value(r, 1, t1); is(await create(a, tip(1)), 412);
  r = await swap(a2, 1, t2); is(r, 200); value(r, 2, t2); r = await get(a, a.path); is(r, 200); value(r, 2, t2);
});
await test('refuse a swap from another slot', async () => { for (const n of ['0', '1', '3', '9223372036854775807', '18446744073709551615']) is(await swap(a, n, tip(3)), 412); value(await get(a, a.path), 2, t2); });
await test('refuse a write without a clear condition', async () => {
  is(await call('PUT', a.path, {token: a.token, body: tip(3)}), 428);
  for (const h of [{'If-Match': '*'}, {'If-Match': '2'}, {'If-Match': 'W/"2"'}, {'If-Match': '"02"'}, {'If-Match': '"2", "3"'}, {'If-Match': '"-1"'}, {'If-None-Match': '"9"'}, {'If-Match': '"2"', 'If-None-Match': '*'}]) is(await call('PUT', a.path, {token: a.token, body: tip(3), headers: h}), 400, 412);
  value(await get(a, a.path), 2, t2);
});
await test('refuse a tip of the wrong size', async () => { for (const n of [0, 55, 57, 64, 5000]) is(await swap(a, 2, randomBytes(n)), 400, 413); value(await get(a, a.path), 2, t2); });
await test('a register can never be removed', async () => { is(await call('DELETE', a.path, {token: a.token}), 405); value(await get(a, a.path), 2, t2); });
await test(`one winner when 12 devices save at once, ${rounds} times`, async () => {
  const d = await login(), e = await login(d.register); let made = Array.from({length: 12}, () => tip(1)), xs = await Promise.all(made.map((t, i) => create(i % 2 ? d : e, t)));
  for (let slot = 1; ; slot++) {
    const won = xs.flatMap((x, i) => x.status < 300 ? [i] : []); need(won.length === 1, `${won.length} devices were told they won`); xs.forEach((x, i) => i === won[0] || is(x, 412)); value(await get(d, d.path), slot, made[won[0]]);
    if (slot === rounds) break;
    made = made.map(() => tip(slot + 1)); xs = await Promise.all(made.map((t, i) => swap(i % 2 ? d : e, slot, t)));
  }
});

// Logins.
await test('refuse everyone without a valid login', async () => {
  const x = box(4096); await put(a, x);
  for (const headers of [{}, {Authorization: 'Bearer ' + randomBytes(32).toString('base64url')}, {Authorization: 'Bearer '}, {Authorization: a.token}, {Authorization: 'Basic ' + a.token}, {Authorization: 'Bearer ' + a.token.slice(0, -1)}])
    for (const [m, p, body] of [['GET', x.path], ['PUT', box(16).path, randomBytes(16)], ['GET', a.path], ['PUT', a.path, tip(3)], ['DELETE', x.path]]) is(await call(m, p, {headers: {...headers, 'If-Match': '"2"'}, body}), 401);
  is(await call('GET', a.path + '?token=' + a.token), 401);
});
const plain = r => JSON.stringify([r.status, r.body.toString(), r.headers.etag, r.headers['content-type']]);
await test('one vault learns nothing about another', async () => {
  const x = box(4096), none = vault(); await put(a, x);
  need(plain(await get(b, x.path)) === plain(await get(b, box(16).path)) && (await get(b, x.path)).status === 404, 'the answer shows that another vault has this box');
  need(plain(await get(b, a.path)) === plain(await get(b, '/registers/' + none)) && (await get(b, a.path)).status === 404, 'the answer shows that this register exists');
  for (const h of [{'If-None-Match': '*'}, {'If-Match': '"2"'}]) { const [r, s] = [await call('PUT', a.path, {token: b.token, body: tip(3), headers: h}), await call('PUT', '/registers/' + none, {token: b.token, body: tip(3), headers: h})]; is(r, 404, 403); need(plain(r) === plain(s), 'the answer shows that this register exists'); }
  is(await call('DELETE', x.path, {token: b.token}), 204, 200, 404, 405); need((await get(a, x.path)).body.equals(x.bytes), 'another vault removed the box');
  value(await get(a, a.path), 2, t2); is(await put(b, x), 200, 201, 204); need((await get(b, x.path)).body.equals(x.bytes), 'the same box in a second vault is missing');
});
await test('end one login at once and keep the others', async () => { const d = await login(a.register); is(await get(d, a.path), 200); await tell({revoke: d.token}); is(await get(d, a.path), 401); is(await swap(d, 2, tip(3)), 401); is(await get(a, a.path), 200); });

// Behaviour.
await test('no copies in caches', async () => { const x = box(4096); await put(a, x); for (const p of [a.path, x.path, box(16).path]) need(/\bno-store\b/.test((await get(a, p)).headers['cache-control'] ?? ''), 'Cache-Control: no-store is missing'); });
await test('refuse strange addresses calmly', async () => {
  const h = '0'.repeat(96); for (const p of ['/', '/boxes', '/boxes/', '/boxes/' + 'A'.repeat(96), '/boxes/' + h + '0', '/boxes/' + h.slice(1), '/boxes/..%2f..%2fetc%2fpasswd', '/boxes/../registers/' + a.register, '/registers/' + a.register.toUpperCase() + 'x', '/%00', '/logins', '/boxes/' + h + '%0a'])
    for (const m of ['GET', 'PUT', 'POST']) { const r = await call(m, p, {token: a.token, body: m === 'GET' ? undefined : tip(3), headers: {'If-Match': '"2"'}}); need(r.status >= 400 && r.status < 500, `${m} ${p} gave status ${r.status}`); }
  value(await get(a, a.path), 2, t2);
});
await test('serve others while connections hang', async () => {
  const slow = Array.from({length: 40}, () => { const s = connect(port, '127.0.0.1', () => s.write('PUT /boxes/' + '0'.repeat(96) + ' HTTP/1.1\r\nHost: x\r\n')); s.on('error', () => {}); return s; });
  await wait(100); const from = Date.now(); try { is(await get(a, a.path), 200); need(Date.now() - from < 5000, 'the server waited for the slow connections'); } finally { slow.forEach(s => s.destroy()); }
});
await test('keep everything after a restart', async () => {
  const d = await login(), gone = await login(d.register), x = box(65536), t = tip(1); await put(d, x); await create(d, t); await tell({revoke: gone.token});
  await kill(); await start();
  need((await get(d, x.path)).body.equals(x.bytes), 'a box is gone'); value(await get(d, d.path), 1, t); is(await get(gone, d.path), 401);
});
await test(`lose nothing that was confirmed when the power goes, ${rounds} times`, async () => {
  const d = await login(); let slot = 1, now = tip(1); await create(d, now);
  for (let i = 0; i < rounds; i++) {
    const kept = [], next = []; let run = true;
    const writers = [0, 1, 2].map(async () => { while (run) { const x = box(200000); try { if ((await put(d, x)).status < 300) kept.push(x); } catch { return; } } });
    const saver = (async () => { while (run) { const t = tip(slot + 1); next[0] = t; try { const r = await swap(d, slot, t); if (r.status < 300) { slot++; now = t; next.length = 0; } } catch { return; } } })();
    await wait(30 + 17 * i); await kill(); run = false; await Promise.all([...writers, saver]); await start();
    const r = await get(d, d.path), v = r.body; is(r, 200);
    if (v.readBigUInt64BE(0) !== BigInt(slot)) { need(next[0] && v.readBigUInt64BE(0) === BigInt(slot + 1) && v.subarray(8).equals(next[0]), 'a confirmed save is gone, or the value is mixed'); slot++; now = next[0]; } else need(v.subarray(8).equals(now), 'the tip changed and the slot did not');
    for (const x of kept) need((await get(d, x.path)).body.equals(x.bytes), 'a confirmed box is gone');
  }
});
await test('a login that can only read', async () => {
  const d = await login(), x = box(5000), t = tip(1); await put(d, x); await create(d, t); let e; try { e = await login(d.register, {read: true}); } catch { throw new NotBuilt('logins that can only read'); }
  const y = box(100), tried = await put(e, y); if (tried.status < 300) throw new Error('it could write a box. Refuse unknown fields in a login, or build it'); is(tried, 403); value(await get(e, d.path), 1, t); need((await get(e, x.path)).body.equals(x.bytes), 'it can not read');
  is(await swap(e, 1, tip(2)), 403); is(await call('DELETE', x.path, {token: e.token}), 403); is(await get(d, y.path), 404); value(await get(d, d.path), 1, t); need((await get(d, x.path)).status === 200, 'a box is gone');
  await kill(); await start(); is(await swap(e, 1, tip(2)), 403); const last = tip(2); value(await swap(d, 1, last), 2, last);
});
// Drops, where other people leave sealed parcels.
let drops = true; const later = f => async () => { if (!drops) throw new NotBuilt('drops'); await f(); };
const proof = t => sha384(Buffer.concat([Buffer.from('vaults/cloud/1/drop\0'), Buffer.from(t, 'base64url')]));
async function drop(d) { const token = randomBytes(32).toString('base64url'), path = '/drops/' + vault(); tokens.push(token); return {token, path, made: await call('PUT', path, {token: d.token, body: proof(token)})}; }
const parcel = (n = 32768) => { const bytes = randomBytes(n), name = sha384(bytes); return {bytes, name, at: x => `${x.path}/${name.toString('hex')}`}; }, leave = (x, p, token = x.token) => call('PUT', p.at(x), {token, body: p.bytes});
await test('leave a parcel in a drop and fetch it', async () => {
  const d = await login(), x = await drop(d); if ([404, 405, 501].includes(x.made.status)) { drops = false; throw new NotBuilt('drops'); } is(x.made, 200, 201, 204);
  const small = parcel(), big = parcel(131072); is(await leave(x, small), 200, 201, 204); is(await leave(x, big), 200, 201, 204); is(await leave(x, small), 200, 201, 204);
  const list = await get(d, x.path); is(list, 200); need(list.body.length === 96 && [small, big].every(p => [0, 48].some(i => list.body.subarray(i, i + 48).equals(p.name))), 'the list must hold each digest once, 48 bytes each');
  need((await get(d, small.at(x))).body.equals(small.bytes), 'other bytes came back'); is(await call('DELETE', small.at(x), {token: d.token}), 200, 204); is(await get(d, small.at(x)), 404); need((await get(d, x.path)).body.equals(big.name), 'the wrong parcel was removed');
  const again = await login(d.register); need((await get(again, x.path)).body.equals(big.name), "another device of the same person can't read it");
});
await test("a drop's token leaves parcels and does nothing else", later(async () => {
  const d = await login(), x = await drop(d), p = parcel(), b = box(4096), t = tip(1); await create(d, t); await leave(x, p);
  for (const [method, path, body] of [['GET', x.path], ['GET', p.at(x)], ['DELETE', p.at(x)], ['DELETE', x.path], ['PUT', x.path, proof(x.token)], ['GET', d.path], ['PUT', b.path, b.bytes]]) is(await call(method, path, {token: x.token, body}), 401, 403, 404);
  need((await get(d, x.path)).body.equals(p.name), 'something changed');
}));
await test('nobody else can use or find a drop', later(async () => {
  const d = await login(), e = await login(), x = await drop(d), y = await drop(e), p = parcel(); await leave(x, p);
  is(await leave(x, parcel(), y.token), 401, 403); is(await call('PUT', p.at(x), {body: p.bytes}), 401);
  const none = {path: '/drops/' + vault()}; need((await leave(none, p, y.token)).status === (await leave(x, parcel(), y.token)).status, 'the answer shows whether a drop exists');
  for (const path of [x.path, p.at(x)]) { is(await get(e, path), 404); is(await call('DELETE', path, {token: e.token}), 404); } is(await call('PUT', x.path, {token: e.token, body: proof(y.token)}), 404, 409, 412);
  is(await leave(x, parcel()), 200, 201, 204); need((await get(d, x.path)).body.length === 96, 'a stranger changed the drop');
}));
await test('refuse a parcel with a wrong digest or size', later(async () => {
  const d = await login(), x = await drop(d), p = parcel(), q = parcel(); is(await call('PUT', p.at(x), {token: x.token, body: q.bytes}), 422, 400); is(await leave(x, parcel(1000)), 413, 422, 400); const r = await leave(x, parcel(2097152)).catch(() => null); if (r) is(r, 413, 422, 400); need(!(await get(d, x.path)).body.length, 'it was stored');
}));
await test('a removed drop takes no more, and a new token ends the old one', later(async () => {
  const d = await login(), x = await drop(d), fresh = randomBytes(32).toString('base64url'); tokens.push(fresh); is(await call('PUT', x.path, {token: d.token, body: proof(fresh)}), 200, 201, 204); is(await leave(x, parcel()), 401, 403); is(await leave(x, parcel(), fresh), 200, 201, 204);
  is(await call('DELETE', x.path, {token: d.token}), 200, 204); is(await leave(x, parcel(), fresh), 401, 403); is(await get(d, x.path), 404);
}));
await test('parcels survive a power cut', later(async () => { const d = await login(), x = await drop(d), p = parcel(); is(await leave(x, p), 200, 201, 204); await kill(); await start(); need((await get(d, p.at(x))).body.equals(p.bytes), 'a confirmed parcel is gone'); }));
await test('no login in any file or message', () => {
  const forms = tokens.flatMap(t => [t, Buffer.from(t).toString('base64'), Buffer.from(t, 'base64url').toString('hex')]).map(x => Buffer.from(x)); need(!forms.some(x => printed.includes(x.toString())), 'the server printed a login');
  const look = d => { for (const e of readdirSync(d, {withFileTypes: true})) { const p = join(d, e.name); if (e.isDirectory()) look(p); else if (e.isFile()) { const x = readFileSync(p); need(!forms.some(t => x.includes(t)) && !tokens.some(t => x.includes(Buffer.from(t, 'base64url'))), 'a login is readable in ' + e.name); } } }; look(state);
});
await kill(); rmSync(state, {recursive: true, force: true});
finish('Server', results, [
  'Tested over plain HTTP on this computer. Not tested: TLS, the proxy, limits on requests, storage and drops, removing old parcels, alarms, backups, and how people get and lose their logins.',
  'Restore a backup into an empty place before anyone relies on the server. An old backup looks like a rollback, so clients will refuse to save until the owner decides.',
  'A pass shows that the server follows section 12. It does not show that it is private, available or safe.']);
