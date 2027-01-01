// Test-only example of the three core driver operations. Use synthetic inputs.
import {readFileSync} from 'node:fs';
import * as R from './primitives.mjs';
import {follow} from './history.mjs';
import {checkCover, readInventory} from './vault.mjs';

const b64 = x => x.toString('base64');
const {un} = R;
function run(q) {
  if (q.op === 'cover') {
    const version = BigInt(q.version);
    const c = R.openBox(R.KIND.cover, un(q.key), un(q.vault), R.zero(32), version, un(q.box));
    checkCover(c, version);
    return {ok: true};
  }
  const input = {
    vault: un(q.vault), root: un(q.root), tip: un(q.tip), store: q.boxes,
    accepted: q.accepted && {tip: un(q.accepted.tip), record: un(q.accepted.record), head: q.accepted.head && un(q.accepted.head)},
    device: q.device && {id: un(q.device.id), seed: un(q.device.seed)},
    newRoot: q.newRoot && un(q.newRoot),
    extra: id => q.extraSecrets?.[b64(id)] && un(q.extraSecrets[b64(id)])
  };
  if (q.op === 'follow') {
    const at = follow(input);
    return {number: String(at.number), record: b64(at.raw), recordDigest: b64(R.hash('record', at.raw)), root: b64(at.root)};
  }
  R.need(q.op === 'inventory', 'unsupported operation');
  const {number, recordDigest, items, closed} = readInventory(input);
  return {number: String(number), recordDigest: b64(recordDigest), closed,
    items: items.map(i => ({id: b64(i.id), kind: Number(i.kind), version: String(i.version), digest: b64(i.digest)}))};
}

try { console.log(JSON.stringify(run(JSON.parse(readFileSync(0, 'utf8'))))); }
catch { console.log(JSON.stringify({refused: true})); }
