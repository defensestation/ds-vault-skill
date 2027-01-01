import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';

function setup(t) {
  const home = mkdtempSync(join(tmpdir(), 'ds-vault-install-'));
  t.after(() => rmSync(home, {recursive: true, force: true}));
  const claudeRoot = join(home, '.claude');
  const claude = join(claudeRoot, 'skills/ds-vault');
  const codex = join(home, '.agents/skills/ds-vault');
  const program = fileURLToPath(new URL('../install-local.mjs', import.meta.url));
  const run = (...args) => spawnSync(process.execPath, [program, ...args], {
    encoding: 'utf8', cwd: home, env: {...process.env, HOME: home, USERPROFILE: home, CLAUDE_CONFIG_DIR: claudeRoot},
  });
  return {run, claude, codex, claudeRoot};
}

test('a local upgrade preserves the previous skill outside discovery and repeated installs do nothing', t => {
  const {run, claude, claudeRoot, codex} = setup(t);
  mkdirSync(claude, {recursive: true});
  writeFileSync(join(claude, 'personal'), 'keep');
  assert.equal(run().status, 1);
  assert.equal(existsSync(codex), false);
  const result = run('--update');
  assert.equal(result.status, 0, result.stderr);
  const backups = readdirSync(claudeRoot).filter(name => name.startsWith('.ds-vault-install-'));
  assert.equal(backups.length, 1);
  assert.equal(readFileSync(join(claudeRoot, backups[0], 'previous/personal'), 'utf8'), 'keep');
  for (const installed of [codex, claude]) {
    assert.equal(existsSync(join(installed, 'personal')), false);
    assert.deepEqual(readFileSync(join(installed, 'SKILL.md')), readFileSync(new URL('../ds-vault/SKILL.md', import.meta.url)));
    assert.ok(existsSync(join(installed, 'format/core/runtime.md')));
    assert.ok(existsSync(join(installed, 'scripts/check-runtime.mjs')));
  }
  assert.equal(run().status, 0);
  assert.equal(readdirSync(claudeRoot).length, 2);
});

test('a linked installation is left alone and neither target is replaced', t => {
  const {run, claude, claudeRoot, codex} = setup(t);
  mkdirSync(join(claudeRoot, 'skills'), {recursive: true});
  symlinkSync(claudeRoot, claude, 'dir');
  assert.equal(run('--update').status, 1);
  assert.equal(existsSync(codex), false);
  assert.ok(existsSync(claude));
});
