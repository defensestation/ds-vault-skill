import assert from 'node:assert/strict';
import test from 'node:test';
import {handler, registerAccess} from '../ds-vault/examples/service_host.mjs';

const message = q => Buffer.from(JSON.stringify(q));
const get = {op: 'get', item: Buffer.alloc(32).toString('base64url')};
const denied = {refused: 'denied'};

test('no grace at startup or on a new unlock, even when selected', async () => {
  let state = 'offline';
  const options = {offlineGraceSeconds: 900, refresh: () => state};
  const check = registerAccess(options);
  assert.equal(await check(), null);
  state = true;
  assert.equal(await check(), 'current');
  state = 'offline';
  assert.equal(await registerAccess(options)(), null);
});

test('invalid settings cannot extend access and service messages cannot set policy', async () => {
  for (const offlineGraceSeconds of [undefined, 0, -1, 901, 90.5, '900', true, Infinity]) {
    let t = 0;
    const register = registerAccess({now: () => t, offlineGraceSeconds, refresh: () => t ? 'offline' : true});
    const serve = handler({locked: () => false, register, use: () => ({ok: true})});
    assert.equal((await serve(message(get))).ok, true);
    t = 60;
    assert.deepEqual(await serve(message(get)), denied);
    assert.deepEqual(await serve(message({...get, offlineGraceSeconds: 900})), {refused: 'invalid'});
  }
  const serve = handler({locked: () => false, use: () => ({ok: true})});
  assert.deepEqual(await serve(message(get)), denied);
});

test('an invalid response, verifier exception or reversed clock invalidates the old check', async () => {
  for (const bad of ['invalid', 'exception', 'clock']) {
    let t = 100, state = true;
    const check = registerAccess({now: () => t, offlineGraceSeconds: 900, refresh() {
      if (state === 'exception') throw new Error('verification failed');
      return state;
    }});
    assert.equal(await check(), 'current');
    t = bad === 'clock' ? 99 : 160;
    state = bad;
    assert.equal(await check(), null);
    t = 161;
    state = 'offline';
    assert.equal(await check(), null);
    state = true;
    assert.equal(await check(), 'current');
  }
});

test('in-flight checks share one refresh and include elapsed time in the cutoff', async () => {
  let t = 0, calls = 0, complete;
  const check = registerAccess({now: () => t, offlineGraceSeconds: 120, refresh() {
    calls++;
    if (calls === 1) return true;
    return new Promise(resolve => { complete = resolve; });
  }});
  assert.equal(await check(), 'current');
  t = 59;
  assert.equal(await check(), 'current');
  t = 60;
  const a = check(), b = check();
  assert.equal(calls, 2);
  t = 120;
  complete('offline');
  assert.deepEqual(await Promise.all([a, b]), [null, null]);
});

test('grace passes only eligible requests to the standing permission evaluator', async () => {
  let t = 0;
  const modes = [];
  const register = registerAccess({now: () => t, offlineGraceSeconds: 120, refresh: () => t ? 'offline' : true});
  const serve = handler({locked: () => false, register,
    use(q, work, mode) { modes.push(mode); return null; },
    question() { assert.fail('offline question'); }
  });
  assert.deepEqual(await serve(message(get)), denied);
  t = 60;
  assert.deepEqual(await serve(message(get)), denied);
  const nonce = Buffer.alloc(32).toString('base64url');
  assert.deepEqual(await serve(message({...get, approval: {nonce, number: '1'}})), denied);
  assert.deepEqual(await serve(message({op: 'asked', ask: nonce})), denied);
  assert.deepEqual(modes, ['current', 'standing']);
});
