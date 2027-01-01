// Focused test fixture for test-service.mjs --group freshness. Session and
// freshness checks use the example. Only the two known test tips are recognized.
// No real vault operations, credentials, provider or permission evaluator.
import {createInterface} from 'node:readline';
import {readFileSync} from 'node:fs';
import {connection, handler, registerAccess, session} from '../ds-vault/examples/service_host.mjs';
import {StandIn} from '../ds-vault/scripts/stand-in-host.mjs';
import * as R from '../ds-vault/format/reader.mjs';

const {services} = JSON.parse(readFileSync(new URL('../ds-vault/format/format.json', import.meta.url)));
const lines = createInterface({input: process.stdin})[Symbol.asyncIterator]();
const send = data => console.log(JSON.stringify(data));
const line = async () => JSON.parse((await lines.next()).value);
const {start} = await line();
let now = Number(start.now), active = false, respond;
const code = Buffer.from(start.code, 'base64');
const host = new StandIn(R, code, '');
const register = registerAccess({
  now: () => now, offlineGraceSeconds: start.offlineGraceSeconds,
  async refresh() {
    send({look: true});
    const reply = await line();
    if (reply.offline) return 'offline';
    active = reply.tip === services.vault.tip;
    return active || reply.tip === services.suspended.tip;
  }
});
const handle = handler({
  locked: () => false, register, fresh: start.fresh,
  use(q, work) {
    if (!active) return null;
    if (q.approval || q.op !== 'get') throw new Error('unexpected dispatch during outage');
    return work({revision: 4, values: [{label: 'Password', type: 1, state: 2, value: Buffer.from('test')}]});
  }
});
send({ready: true});
for (;;) {
  const req = await line();
  if (req.session) {
    respond = session(connection(code), key => host.encap(key), handle);
    send({ready: true});
  } else if (req.now) {
    now = Number(req.now);
    send({ok: true});
  } else {
    const bytes = await respond(Buffer.from(req.message, 'base64'));
    send({message: bytes?.toString('base64') ?? null});
  }
}
