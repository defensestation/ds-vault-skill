// Shared by all testers. The program under test is started once for every
// request. It reads one JSON object from standard input and writes one to
// standard output. Bytes are base64 and 64-bit numbers are decimal text.
import {spawn} from 'node:child_process';
import {createHash} from 'node:crypto';
import {existsSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync} from 'node:fs';
import {dirname, join, resolve} from 'node:path';
import {fileURLToPath, pathToFileURL} from 'node:url';

export const here = dirname(fileURLToPath(import.meta.url));
export const b64 = x => Buffer.from(x).toString('base64');
export const un = s => {
  if (typeof s !== 'string' || !/^[A-Za-z0-9+/]*={0,2}$/.test(s)) throw new Error('answer holds something that is not base64');
  return Buffer.from(s, 'base64');
};
export const sha384 = x => createHash('sha384').update(x).digest();
const sha256 = x => createHash('sha256').update(x).digest('hex');

export function options(argv) {
  const cut = argv.indexOf('--'), flags = {}, own = argv.slice(0, cut < 0 ? argv.length : cut);
  for (let i = 0; i < own.length; i += 2) flags[own[i].replace(/^--/, '')] = own[i + 1];
  return {flags, command: cut < 0 ? [] : argv.slice(cut + 1)};
}

// Block the whole test store. A reachable store with a missing register is a different error.
export async function withoutStorage(folder, run) {
  const away = folder + '.disconnected';
  renameSync(folder, away);
  try {
    writeFileSync(folder, 'unreachable');
    return await run();
  } finally {
    rmSync(folder, {force: true});
    renameSync(away, folder);
  }
}

// killAfter stops the program after that many milliseconds, to act out a crash.
// killWhen does the same when that promise is done.
export function ask(command, request, {timeout = 60000, killAfter, killWhen, secrets = []} = {}) {
  return new Promise((done, fail) => {
    const p = spawn(command[0], command.slice(1), {stdio: ['pipe', 'pipe', 'pipe']});
    let out = '', err = '', late = false;
    killWhen?.then(() => p.kill('SIGKILL'));
    const timer = setTimeout(() => { late = killAfter === undefined; p.kill('SIGKILL'); }, killAfter ?? timeout);
    p.stdout.on('data', x => { out += x; });
    p.stderr.on('data', x => { err += x; });
    p.stdin.on('error', () => {});
    p.on('error', e => { clearTimeout(timer); fail(new Error('could not start the program: ' + e.message)); });
    p.on('close', code => {
      clearTimeout(timer);
      // Everything the program prints for people must be free of secrets.
      const leak = secrets.find(x => err.includes(x));
      if (leak) return fail(new Error('a secret appeared in the error output'));
      if (killAfter !== undefined || killWhen) return done({killed: code !== 0});
      if (late) return fail(new Error('no answer in time'));
      if (code !== 0) return fail(new Error(`program stopped with code ${code}: ${err.trim().slice(-300)}`));
      let answer;
      try { answer = JSON.parse(out); } catch { return fail(new Error('answer is not one JSON object')); }
      if (!answer || typeof answer !== 'object' || Array.isArray(answer)) return fail(new Error('answer is not one JSON object'));
      done(answer);
    });
    p.stdin.end(JSON.stringify(request));
  });
}

// The project's own reader, kept beside the test data. It needs OpenSSL 3.5.
export const loadReader = data => import(pathToFileURL(join(dirname(data), 'reader.mjs')).href);

// The salt of a box, and where every item of an open vault is kept.
export const saltOf = x => x.subarray(...(x[5] === 7 ? [56, 88] : [8, 40])).toString('hex');
export function contentsOf(R, v, root, store, extra = {}) {
  const out = new Map(), box = d => un(store[d.toString('hex')]), {cat, kdf, u64} = R;
  for (const l of v.cover.get(3)) {
    const id = l.get(1), slot = l.get(4), secret = extra[b64(id)];
    if (slot && !secret) continue;
    const key = slot ? R.unseal(un(secret), 'slot', slot.subarray(0, 32), cat(v.vault, id), slot.subarray(32)) : kdf(root, 'locker', cat(v.vault, id), 32);
    for (const e of R.openBox(R.KIND.book, kdf(key, 'book', cat(v.vault, id), 32), v.vault, id, l.get(3)[1], box(l.get(3)[0])).get(2)) {
      const [address, version] = e.get(5), x = box(address), wrap = kdf(key, 'wrap', cat(v.vault, id, e.get(1), u64(version)), 32);
      const dataKey = R.unseal(wrap, 'data', x.subarray(8, 40), cat(x.subarray(0, 8), v.vault, e.get(1), u64(version)), x.subarray(40, 88));
      out.set(b64(e.get(1)), {locker: b64(id), extra: !!slot, key: key.toString('hex'), entry: e, link: e.get(5), dataKey: dataKey.toString('hex'), files: R.openItem({wrap}, v.vault, e.get(1), version, x).get(9) ?? []});
    }
  }
  return out;
}

export const need = (ok, why) => { if (!ok) throw new Error(why); };
// Ends a test for a part that the program doesn't have. It never counts as passed.
export class NotBuilt extends Error {}
export function suite() {
  const results = [];
  return {
    results,
    async test(name, f) {
      try { await f(); results.push({name, pass: true}); } catch (e) {
        if (e instanceof NotBuilt) { results.push({name, missing: e.message}); return; }
        results.push({name, pass: false, why: e.message});
        console.log(`FAIL  ${name}: ${e.message}`);
      }
    },
  };
}

export function findData(flag) {
  const places = [flag, join(here, '../format/format.json'), join(here, '../../format/format.json'), join(here, '../../../format/format.json')].filter(Boolean);
  const found = places.find(p => existsSync(p));
  if (!found) throw new Error('format.json not found. Pass --data with its path.');
  return resolve(found);
}

// Compares the testers and test data with the published checksums. This catches
// an accidental edit. It can't stop someone who also edits the checksums.
export function testFiles(data) {
  const files = new Map();
  function modules(folder, prefix) {
    for (const name of readdirSync(folder).sort()) {
      if (name.endsWith('.mjs')) files.set(prefix + name, join(folder, name));
    }
  }
  modules(here, 'scripts/');
  if (data) {
    files.set('format/format.json', data);
    files.set('format/reader.mjs', join(dirname(data), 'reader.mjs'));
    modules(join(dirname(data), '../conformance/reference'), 'reference/');
  }
  return files;
}

export function checksums(data) {
  return Array.from(testFiles(data), ([name, path]) => sha256(readFileSync(path)) + '  ' + name + '\n').join('');
}

export function unchanged(data) {
  const published = readFileSync(join(here, 'checksums.txt'), 'utf8').trim().split('\n');
  const expected = new Map(published.map(line => line.split(/\s+/).reverse())
    .filter(([name]) => data || name.startsWith('scripts/')));
  const files = testFiles(data);
  return [...new Set([...expected.keys(), ...files.keys()])].filter(name =>
    !files.has(name) || expected.get(name) !== sha256(readFileSync(files.get(name))));
}

export function finish(title, results, notes, data) {
  const left = results.filter(r => r.missing), bad = results.filter(r => !r.pass && !r.missing).length, edited = unchanged(data);
  const without = [...new Set(left.map(r => r.missing))].join(', ');
  console.log(`\n${title}: ${results.length - bad - left.length} passed, ${bad} failed${left.length ? `, ${left.length} not tested` : ''}`);
  if (without) console.log('NOTE  Not built, so not tested: ' + without + '. Say this in the report.');
  for (const n of notes) console.log('NOTE  ' + n);
  if (edited.length) console.log('FAIL  changed since publication: ' + edited.join(', ') + '. This result does not count.');
  process.exitCode = bad || edited.length || left.length === results.length ? 1 : 0;
  console.log(process.exitCode ? 'RESULT  NOT PASSED' : 'RESULT  PASSED' + (without ? ', without ' + without : ''));
  // Some versions of Node can hang while they shut down, so leave at once.
  process.stdout.write('', () => process.exit());
}
