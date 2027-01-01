// One disposable vault across independently supplied app adapters.
//   node test-interop.mjs -- appA [args] -- appB [args] [-- appC [args]]
import {mkdirSync, mkdtempSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {randomBytes} from 'node:crypto';
import {ask, b64, findData, finish, loadReader, need} from './common.mjs';
import {checkpoint, register, verifyItems} from './interop.mjs';

const commands = [];
for (const arg of process.argv.slice(2)) {
  if (arg === '--') commands.push([]);
  else if (commands.length) commands.at(-1).push(arg);
  else break;
}
if (![2, 3].includes(commands.length) || commands.some(c => !c[0]) ||
    new Set(commands.map(c => JSON.stringify(c))).size !== commands.length || process.argv[2] !== '--') {
  console.error('usage: node test-interop.mjs -- appA [args] -- appB [args] [-- appC [args]]');
  process.exit(2);
}
const data = findData(), R = await loadReader(data);
const work = mkdtempSync(join(tmpdir(), 'vault-interop-')), storage = join(work, 'storage');
const unlock = {do: 'unlock'}, sync = {do: 'sync'}, confirm = {do: 'finish', typed: 'right'};
const random = () => b64(randomBytes(24));
const login = {do: 'add', name: 'bank', host: 'bank.example', username: 'sam', password: random()};
const secret = {do: 'add-secret', name: 'orders', host: 'db.example', value: b64(randomBytes(32))};
const changed = {...login, password: random()};
const secrets = [login.password, changed.password, secret.value], results = [];
let now = 1788000000, current, sheets, expectedLogin, expectedSecret, stage;

function device(role, generation) {
  const name = role + generation, state = join(work, name, 'state'), cache = join(work, name, 'cache');
  const password = random(), deviceSecret = b64(randomBytes(32));
  const command = commands['ABC'.indexOf(role)] ?? commands[0];
  mkdirSync(state, {recursive: true});
  mkdirSync(cache);
  secrets.push(password, deviceSecret);
  async function run(steps, refusal = false) {
    const q = {op: 'app', interop: 1, state, cache, storage, password, deviceSecret, now: String(now += 60), steps};
    let a;
    try { a = await ask(command, q, {timeout: 240000, secrets}); }
    catch { throw new Error(name + ' adapter failed, timed out or printed sensitive data'); }
    need(Array.isArray(a.results) && a.results.length === steps.length, name + ' missing step results');
    for (const [i, r] of a.results.entries()) {
      const label = name + ' ' + steps[i].do;
      need(r && !r.unsupported && typeof r.ok === 'boolean' && typeof r.saving === 'boolean' &&
        ['none', 'locked', 'open'].includes(r.state), label + ' unsupported or invalid result');
      if (!refusal) need(r.ok, label + ' refused');
    }
    return a.results;
  }
  return {name, run};
}

function check(action, writer) {
  const next = checkpoint(R, storage, sheets, current, action, writer);
  verifyItems(R, next, expectedLogin, expectedSecret, current, expectedLogin === changed && action === 0);
  current = next;
}
function completed(name) {
  results.push({name, pass: true});
  console.log('PASS  ' + name);
}
function useSheets(shown) {
  need(typeof shown.vault === 'string' && Array.isArray(shown.halves) && shown.halves.length === 2 &&
    Array.isArray(shown.keys) && shown.keys.length, 'missing recovery sheets');
  secrets.push(...shown.halves, ...shown.keys.map(k => k.seed).filter(Boolean));
  sheets = {vault: shown.vault, halves: shown.halves, keys: shown.keys};
}
async function pair(owner, fresh) {
  stage = owner.name + ' enrolls ' + fresh.name;
  const [start] = await fresh.run([{do: 'join', name: fresh.name}]);
  let message = start.message;
  for (let i = 0; i < 4; i++) {
    need(typeof message === 'string' && message.length, 'missing pairing message');
    const step = i ? {do: 'continue', message} : {do: 'add-device', message, keys: sheets.keys};
    const r = (await (i % 2 ? fresh.run([step]) : owner.run([unlock, step]))).at(-1);
    if (i === 3) need(r.done === true && r.state === 'open' && r.saving, 'pairing incomplete');
    message = r.message;
  }
  const old = current.record.get(12);
  check(3, owner.id);
  const added = current.record.get(12).filter(id => !R.listed(old, id));
  need(added.length === 1 && current.control.get(1).some(d => d.get(1).equals(added[0]) && d.get(2) === fresh.name),
    'wrong enrollment');
  fresh.id = added[0];
  completed(stage);
}

async function read(d) {
  stage = d.name + ' verifies history and reads both values';
  const [, , shown, value, synced] = await d.run([unlock, sync, {do: 'show', name: login.name, times: 1},
    {do: 'show-secret', name: secret.name}, sync]);
  need(shown.password === changed.password && value.value === secret.value, 'stale or incorrect value');
  check(undefined, d.id);
  need(synced.state === 'open' && synced.saving && !synced.offline && !synced.pending &&
    synced.tip === b64(current.tip) && synced.recordDigest === current.recordDigest, 'wrong accepted tip or owner record');
  completed(stage);
}

try {
  mkdirSync(storage);
  const a = device('A', 1), b = device('B', 1), c = device('C', 1);
  stage = 'A creates a vault and a login';
  const [created, ready] = await a.run([{do: 'create'}, confirm]);
  need(ready.state === 'open' && ready.saving, 'setup incomplete');
  useSheets(created);
  check();
  a.id = current.record.get(12)[0];
  await a.run([unlock, login]);
  expectedLogin = login;
  check(0, a.id);
  completed(stage);

  await pair(a, b);
  stage = 'B adds an application secret';
  await b.run([unlock, sync, secret]);
  expectedSecret = secret;
  check(0, b.id);
  completed(stage);

  stage = 'A accepts the secret before enrolling C';
  await a.run([unlock, sync]);
  check(undefined, a.id);
  await pair(a, c);
  stage = 'C changes the login password';
  await c.run([unlock, sync, {do: 'edit', name: login.name, set: {password: changed.password}}]);
  expectedLogin = changed;
  check(0, c.id);
  completed(stage);
  await read(a);

  stage = 'B restores on a fresh installation with the original sheets';
  const replacement = device('B', 2);
  const [restored, done] = await replacement.run([{do: 'restore', register: b64(current.id), ...sheets}, confirm]);
  need(done.state === 'open' && done.saving && !restored.halves?.some(x => sheets.halves.includes(x)),
    'restore incomplete or reused a kit half');
  useSheets(restored);
  check(7);
  replacement.id = current.record.get(12)[0];
  completed(stage);

  for (const old of [a, b, c]) {
    stage = old.name + ' cannot save after recovery';
    const [, s, add] = await old.run([unlock, sync, {...login, name: 'late'}], true);
    need(!s.ok && !s.saving && !add.ok && !add.saving && !add.pending, 'old device still authorized');
    need(register(storage).raw.equals(current.raw), 'blocked device changed the register');
    completed(stage);
  }
  const freshA = device('A', 2), freshC = device('C', 2);
  await pair(replacement, freshA);
  await pair(replacement, freshC);
  const recovered = [freshA, replacement, freshC];
  for (const d of recovered) await read(d);

  // Displays may flush activity. Require a common final tip after those writes.
  stage = 'all three installations accept the same recovered history';
  for (const d of recovered) {
    const [, r] = await d.run([unlock, sync]);
    need(r.state === 'open' && r.saving && !r.offline && !r.pending &&
      r.tip === b64(current.tip) && r.recordDigest === current.recordDigest, d.name + ' did not converge');
    need(register(storage).raw.equals(current.raw), 'unexpected write during final sync');
  }
  completed(stage);
} catch (error) {
  results.push({name: stage, pass: false});
  console.error('FAIL  ' + stage + ' — ' + error.message);
} finally {
  rmSync(work, {recursive: true, force: true});
}
finish('Interoperability (' + commands.length + ' commands)', results, [
  commands.length === 2 ? 'C used a fresh installation of A.' : 'A, B and C used separate commands.',
  'Report builds and shared dependencies. Different commands do not establish independent implementations or security.'
], data);
