// Install a trusted local checkout. This does not authenticate the publisher.
import {unchanged} from './ds-vault/scripts/common.mjs';
import {createHash} from 'node:crypto';
import {cpSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync} from 'node:fs';
import {homedir} from 'node:os';
import {basename, join} from 'node:path';
import {fileURLToPath} from 'node:url';

const source = fileURLToPath(new URL('./ds-vault/', import.meta.url));
const stat = path => lstatSync(path, {throwIfNoEntry: false});
const wanted = path => basename(path) !== '.DS_Store';

function inventory(root) {
  const files = [];
  function visit(rel) {
    const path = join(root, rel);
    const info = stat(path);
    if (info?.isDirectory()) {
      for (const name of readdirSync(path).filter(wanted).sort()) visit(join(rel, name));
    } else if (info?.isFile()) {
      files.push([rel, createHash('sha256').update(readFileSync(path)).digest('hex')]);
    } else throw Error('Expected a regular file or directory at ' + path);
  }
  visit('');
  return JSON.stringify(files);
}

function install() {
  const args = process.argv.slice(2);
  if (args.length && (args.length !== 1 || args[0] !== '--update')) {
    throw Error('Usage: node install-local.mjs [--update]');
  }
  const expected = inventory(source);
  for (const file of ['SKILL.md', 'format/format.json', 'scripts/checksums.txt', 'references/coverage.md']) {
    if (!stat(join(source, file))?.isFile()) throw Error('Missing ' + file);
  }
  const data = join(source, 'format/format.json');
  if (unchanged(data).length) throw Error('Check the bundled test files before installing');
  const roots = [join(homedir(), '.agents'), process.env.CLAUDE_CONFIG_DIR || join(homedir(), '.claude')];
  const changes = [];
  for (const root of roots) {
    const dest = join(root, 'skills', 'ds-vault');
    const old = stat(dest);
    if (old && !old.isDirectory()) throw Error('Refusing to replace a link or non-directory at ' + dest);
    if (old && inventory(dest) === expected) {
      console.log('Already current', dest);
      continue;
    }
    if (old && !args.length) throw Error('Existing skill at ' + dest + '. Use --update to back it up and install this version.');
    changes.push({root, dest, old});
  }

  // Stage both copies outside discovery paths before changing either installation.
  try {
    for (const entry of changes) {
      mkdirSync(join(entry.root, 'skills'), {recursive: true});
      entry.stage = mkdtempSync(join(entry.root, '.ds-vault-install-'));
      entry.next = join(entry.stage, 'next');
      cpSync(source, entry.next, {recursive: true, filter: wanted});
      if (inventory(entry.next) !== expected) throw Error('Incomplete copy');
    }
    for (const entry of changes) {
      if (entry.old) {
        entry.backup = join(entry.stage, 'previous');
        renameSync(entry.dest, entry.backup);
        console.log('Previous copy preserved at', entry.backup);
      }
      renameSync(entry.next, entry.dest);
      entry.installed = true;
      if (inventory(entry.dest) !== expected) throw Error('Installed files differ from source');
    }
  } catch (err) {
    for (const entry of changes.reverse()) {
      if (entry.installed) renameSync(entry.dest, entry.next);
      if (entry.backup && stat(entry.backup)) renameSync(entry.backup, entry.dest);
    }
    throw err;
  } finally {
    for (const entry of changes) {
      if (entry.stage && !(entry.backup && stat(entry.backup))) rmSync(entry.stage, {recursive: true});
    }
  }
  for (const entry of changes) console.log('Installed and verified', entry.dest);
}

try { install(); }
catch (err) { console.error(err.message); process.exitCode = 1; }
