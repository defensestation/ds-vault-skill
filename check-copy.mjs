// Compare the complete offline bundle, or refresh it from reviewed contracts.
import {copyFileSync, lstatSync, mkdirSync, readFileSync, readdirSync} from 'node:fs';
import {dirname, join} from 'node:path';
import {fileURLToPath} from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const [source, mode, ...extra] = process.argv.slice(2);
if (!source || (mode && mode !== '--write') || extra.length) {
  console.error('usage: node check-copy.mjs <ds-vault-contracts> [--write]');
  process.exit(2);
}
const licences = ['LICENSE.md', 'LICENSE-INTERNAL-USE.md', 'NOTICE.md', 'COMMERCIAL.md', 'CONTRIBUTING.md', 'SECURITY.md'];
const pairs = [
  ['format', 'ds-vault/format'],
  ['conformance/interop.md', 'ds-vault/conformance/interop.md'],
  ['conformance/scripts', 'ds-vault/scripts'],
  ['conformance/reference', 'ds-vault/conformance/reference'],
  ['conformance/fixtures', 'ds-vault/conformance/fixtures'],
  ...licences.flatMap(f => [[f, f], [f, 'ds-vault/' + f]])
];
const stat = path => lstatSync(path, {throwIfNoEntry: false});
const children = path => readdirSync(path).filter(name => name !== '.DS_Store').sort();
function compare(from, to, write) {
  const a = join(source, from), b = join(here, to);
  const src = stat(a), dst = stat(b);
  if (!src || src.isSymbolicLink() || dst?.isSymbolicLink()) return [to];
  if (src.isDirectory()) {
    if (dst && !dst.isDirectory()) return [to];
    if (!dst && !write) return [to];
    if (!dst) mkdirSync(b, {recursive: true});
    const names = new Set([...children(a), ...children(b)]);
    return [...names].flatMap(name => compare(join(from, name), join(to, name), write));
  }
  if (!src.isFile() || (dst && !dst.isFile())) return [to];
  if (dst && readFileSync(a).equals(readFileSync(b))) return [];
  if (write) { mkdirSync(dirname(b), {recursive: true}); copyFileSync(a, b); }
  return write && readFileSync(a).equals(readFileSync(b)) ? [] : [to];
}
for (const folder of [source, join(source, 'conformance'), join(here, 'ds-vault'), join(here, 'ds-vault/conformance')]) {
  if (stat(folder)?.isSymbolicLink()) throw new Error('Unexpected symlink ' + folder);
}
const differences = pairs.flatMap(([a, b]) => compare(a, b, mode === '--write'));
for (const path of differences) console.error('DIFFERENT  ' + path);
console.log(differences.length ? 'NOT THE SAME' : 'THE SAME');
process.exitCode = differences.length ? 1 : 0;
