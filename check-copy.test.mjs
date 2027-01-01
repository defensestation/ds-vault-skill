import {test} from 'node:test';
import assert from 'node:assert/strict';
import {copyFileSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync, readFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join, dirname} from 'node:path';
import {spawnSync} from 'node:child_process';

test('offline copy rejects nested changes, omissions, extras and symlinks', t => {
  const dir = mkdtempSync(join(tmpdir(), 'ds-vault-copy-'));
  t.after(() => rmSync(dir, {recursive: true, force: true}));
  const checker = join(dir, 'check-copy.mjs'), source = join(dir, 'contracts');
  copyFileSync(new URL('./check-copy.mjs', import.meta.url), checker);
  for (const name of ['format/README.md', 'format/core/history.md', 'conformance/fixtures/generate.go', 'conformance/interop.md',
    'conformance/scripts/test-client.mjs', 'conformance/reference/reader.mjs', 'LICENSE.md',
    'LICENSE-INTERNAL-USE.md', 'NOTICE.md', 'COMMERCIAL.md', 'CONTRIBUTING.md', 'SECURITY.md']) {
    const path = join(source, name);
    mkdirSync(dirname(path), {recursive: true});
    writeFileSync(path, name);
  }
  const run = (...args) => spawnSync(process.execPath, [checker, source, ...args], {encoding: 'utf8'});
  assert.equal(run('--write').status, 0);
  assert.equal(run().status, 0);
  const item = join(dir, 'ds-vault/format/core/history.md');
  writeFileSync(item, 'changed');
  assert.match(run().stderr, /history\.md/);
  assert.equal(readFileSync(item, 'utf8'), 'changed');
  rmSync(join(dir, 'ds-vault/scripts/test-client.mjs'));
  assert.match(run().stderr, /test-client\.mjs/);
  assert.equal(run('--write').status, 0);
  const extra = join(dir, 'ds-vault/conformance/reference/extra.mjs');
  writeFileSync(extra, 'keep');
  assert.match(run().stderr, /extra\.mjs/);
  assert.equal(run('--write').status, 1);
  assert.equal(readFileSync(extra, 'utf8'), 'keep');
  rmSync(extra);
  rmSync(item);
  symlinkSync(join(source, 'format/core/history.md'), item);
  assert.equal(run().status, 1);
  assert.equal(run('--write').status, 1);
});
