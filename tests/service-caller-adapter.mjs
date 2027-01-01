// For scripts/test-caller.mjs only. This deliberately returns synthetic
// values to the test driver. Never expose this interface to an application.
import {createInterface} from 'node:readline';
import {Host} from '../ds-vault/examples/service_client.mjs';

const send = data => console.log(JSON.stringify(data));
let host, now;
for await (const text of createInterface({input: process.stdin})) {
  const q = JSON.parse(text);
  if (q.start) {
    const {socket, connection, key} = q.start;
    now = Number(q.start.now);
    host = new Host({connection: {id: Buffer.from(connection, 'base64'), key: Buffer.from(key, 'base64')},
      where: {path: socket}, now: () => now});
    send({ready: true});
  } else if (q.now) {
    now = Number(q.now);
    send({ok: true});
  } else if (q.get) {
    try {
      if (process.argv.includes('--no-cache')) {
        const response = await host.ask({op: 'get', item: q.get});
        if (response.refused) send(response);
        else send({values: Object.fromEntries(response.values.map(v =>
          [v.label, Buffer.from(v.value, 'base64url').toString('base64')]))});
        continue;
      }
      await host.withValues(q.get, values => {
        send({values: Object.fromEntries(Object.entries(values).map(([k,v]) => [k, v.toString('base64')]))});
      }, {failed: q.failed});
    } catch (e) {
      if (!e.reason) throw e;
      send({refused: e.reason});
    }
  } else {
    const answer = await host.ask(q.request);
    send(answer.refused ? answer : {answer});
  }
}
host?.close();
