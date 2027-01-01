import test from 'node:test';
import assert from 'node:assert/strict';
import {webcrypto} from 'node:crypto';
import {EventEmitter} from 'node:events';
import {Host, fromCode} from '../ds-vault/examples/service_client.mjs';
import {handler} from '../ds-vault/examples/service_host.mjs';
import {sealValues, openValues} from '../ds-vault/examples/service_cache.mjs';

const item = Buffer.alloc(32, 5).toString('base64url');
const secret = Buffer.from('synthetic-example-only');
const answer = (fresh = 60) => ({
  ok: true, fresh,
  values: [{label: 'Password', type: 1, value: secret.toString('base64url')}]
});
function setup(t, fresh) {
  const state = {time: 10, calls: 0};
  state.host = new Host({now: () => state.time});
  state.host.ask = async () => { state.calls++; return answer(fresh); };
  t.after(() => state.host.close());
  return state;
}

test('only the owner can set the get lifetime, within 1–3600 seconds', async () => {
  const options = {locked: () => false, register: () => 'current',
    use: (_, work) => work({revision: 1, values: [{label: 'Password', state: 2, type: 1, value: secret}]})};
  const get = more => Buffer.from(JSON.stringify({op: 'get', item, ...more}));
  for (const fresh of [undefined, 1, 30, 3600]) {
    const serve = handler({...options, fresh});
    assert.equal((await serve(get())).fresh, fresh ?? 60);
    assert.deepEqual(await serve(get({fresh: 3600})), {refused: 'invalid'});
  }
  for (const fresh of [0, -1, 3601, 1.5, '60', null, NaN]) {
    assert.throws(() => handler({...options, fresh}), /cache lifetime/);
  }
});

test('an explicit one-hour lifetime expires exactly at the original deadline', async t => {
  const s = setup(t, 3600);
  const use = () => s.host.withValues(item, () => {});
  await use();
  s.time += 3599;
  await use();
  assert.equal(s.calls, 1);
  s.time++;
  await use();
  assert.equal(s.calls, 2);
});

test('each record encrypts the values under a separate Web Crypto key', async () => {
  const values = {Password: secret, Binary: Buffer.from([0, 255, 0])};
  const a = await sealValues(item, 200, values);
  const b = await sealValues(item, 200, values);
  assert.deepEqual(Object.keys(a).sort(), ['ciphertext', 'iv', 'key', 'until']);
  assert.equal(a.key.extractable, false);
  await assert.rejects(webcrypto.subtle.exportKey('raw', a.key));
  assert.notEqual(a.key, b.key);
  assert.notDeepEqual(a.ciphertext, b.ciphertext);
  assert.equal(a.ciphertext.includes(secret), false);
  assert.equal(a.ciphertext.includes(Buffer.from('Password')), false);
  assert.deepEqual(await openValues(item, a), values);
  await assert.rejects(openValues('other', a));
  await assert.rejects(openValues(item, {...a, until: 300}));
  await assert.rejects(openValues(item, {...a, key: b.key}));
  a.ciphertext[0] ^= 1;
  await assert.rejects(openValues(item, a));
});

test('writes and wipes by a caller cannot mutate the cache or another copy', async t => {
  const s = setup(t);
  const [a, b] = await Promise.all([s.host.values(item), s.host.values(item)]);
  for (const x of [a, b]) assert.equal(x.Password.buffer.byteLength, secret.length);
  a.Password.fill(0);
  assert.deepEqual(b.Password, secret);
  b.Password.fill(0);
  await s.host.withValues(item, x => assert.deepEqual(x.Password, secret));
  assert.equal(s.calls, 1);
});

test('callback buffers are wiped on success and failure, even when the callback mutates the object', async t => {
  const s = setup(t);
  let buf;
  await s.host.withValues(item, async values => {
    buf = values.Password;
    await Promise.resolve();
    assert.deepEqual(buf, secret);
    delete values.Password;
  });
  assert.deepEqual(buf, Buffer.alloc(secret.length));
  await assert.rejects(s.host.withValues(item, async values => {
    buf = values.Password;
    assert.deepEqual(buf, secret);
    throw Error('synthetic failure');
  }), /synthetic failure/);
  assert.deepEqual(buf, Buffer.alloc(secret.length));
});

test('expiry, failed login, clock rollback and explicit close invalidate a cached entry', async t => {
  const s = setup(t);
  const use = options => s.host.withValues(item, () => {}, options);
  await use();
  s.time += 59;
  await use();
  assert.equal(s.calls, 1);
  s.time++;
  await use();
  assert.equal(s.calls, 2);
  await use({failed: true});
  s.time -= 2;
  await use();
  s.host.close();
  await use();
  assert.equal(s.calls, 5);
});

test('idle expiry does not depend on another lookup or advancement of a simulated clock', async t => {
  const s = setup(t, 1);
  await s.host.withValues(item, () => {});
  await new Promise(resolve => setTimeout(resolve, 1050));
  await s.host.withValues(item, () => {});
  assert.equal(s.calls, 2);
});

test('failed refresh cannot revive old values and invalid lifetimes cannot populate the cache', async t => {
  const s = setup(t);
  await s.host.withValues(item, () => {});
  s.host.ask = async () => ({refused: 'denied'});
  await assert.rejects(s.host.values(item, {failed: true}), /denied/);
  await assert.rejects(s.host.values(item), /denied/);
  for (const fresh of [undefined, 0, -1, 3601, 1.5, '60', null]) {
    s.host.ask = async () => ({...answer(), fresh});
    await s.host.withValues(item, () => {});
    s.host.ask = async () => ({refused: 'denied'});
    await assert.rejects(s.host.values(item), /denied/);
  }
});

test('closing during a read prevents a late response from refilling the cache', async t => {
  const s = setup(t);
  let release;
  s.host.ask = () => new Promise(resolve => { release = resolve; });
  const pending = s.host.values(item);
  await Promise.resolve();
  s.host.close();
  release(answer());
  await assert.rejects(pending, /closed/);
  s.host.ask = async () => ({refused: 'denied'});
  await assert.rejects(s.host.values(item), /denied/);
});

test('close immediately clears all active callback loans and rejects stale completions after reopen', async t => {
  const {host} = setup(t);
  const waiting = [], held = [];
  let ready;
  const both = new Promise(resolve => { ready = resolve; });
  const work = values => {
    held.push(values.Password);
    delete values.Password;
    return new Promise(resolve => {
      waiting.push(resolve);
      if (waiting.length === 2) ready();
    });
  };
  const calls = [host.withValues(item, work), host.withValues(item, work)];
  await both;
  host.close();
  for (const b of held) assert.deepEqual(b, Buffer.alloc(secret.length));
  await host.withValues(item, async now => {
    for (const done of waiting) done('stale');
    await Promise.all(calls.map(call => assert.rejects(call, /closed/)));
    assert.deepEqual(now.Password, secret);
  });
});

test('closing between value delivery and callback entry cancels the loan and wipes its buffer', async t => {
  const {host} = setup(t);
  const buf = Buffer.from(secret);
  let called = false;
  host.values = async () => ({Password: buf});
  const run = host.withValues(item, () => { called = true; });
  host.close();
  await assert.rejects(run, /closed/);
  assert.equal(called, false);
  assert.deepEqual(buf, Buffer.alloc(secret.length));
});

test('a queued operation cannot reconnect after explicit close', async () => {
  let opens = 0;
  const host = new Host({open() { opens++; throw Error('no connection'); }});
  const pending = host.ask({op: 'status'});
  host.close();
  assert.deepEqual(await pending, {refused: 'offline'});
  assert.equal(opens, 0);
});

test('close during the initial handshake destroys the socket and refuses the request', async () => {
  const socket = new EventEmitter();
  let writes = 0, destroyed = false;
  socket.write = () => { writes++; };
  socket.destroy = () => {
    if (!destroyed) {
      destroyed = true;
      socket.emit('close');
    }
  };
  const host = new Host({connection: fromCode(Buffer.alloc(20, 1)), open: () => socket, wait: 1000});
  const pending = host.ask({op: 'status'});
  await Promise.resolve();
  host.close();
  assert.equal(writes, 1);
  assert.equal(destroyed, true);
  assert.deepEqual(await pending, {refused: 'offline'});
});

test('the serialized working copy is cleared while encryption is still pending', async t => {
  const {host} = setup(t);
  const encrypt = webcrypto.subtle.encrypt.bind(webcrypto.subtle);
  let pending, resume;
  const waiting = new Promise(resolve => { pending = resolve; });
  const pause = new Promise(resolve => { resume = resolve; });
  t.mock.method(webcrypto.subtle, 'encrypt', (params, key, input) => {
    const sealed = encrypt(params, key, input);
    pending({input, contained: input.includes(secret)});
    return pause.then(() => sealed);
  });
  const request = host.values(item);
  const {input, contained} = await waiting;
  host.close();
  const cleared = input.every(byte => byte === 0);
  resume();
  await assert.rejects(request, /closed/);
  assert.equal(contained, true);
  assert.equal(cleared, true);
});
