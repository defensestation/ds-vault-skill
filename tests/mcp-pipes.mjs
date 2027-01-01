// Local regression harness for environments without a Unix socket listener.
// Run as "node tests/mcp-pipes.mjs [caller [--no-cache]]" from the skill repository.
// This substitutes IPC streams only in the isolated test processes. The
// protocol, example, encryption and published assertions stay unchanged.
import {Duplex} from 'node:stream';
import {syncBuiltinESMExports} from 'node:module';
import {fileURLToPath} from 'node:url';
import net from 'node:net';
import child from 'node:child_process';

function streamFor(peer, id) {
  const stream = new Duplex({
    read() {},
    write(bytes, _, cb) {
      if (peer.connected) peer.send({id, bytes}, cb);
      else cb(new Error('closed'));
    },
    destroy(err, cb) {
      peer.off('message', receive);
      if (peer.connected) peer.send({id, close: true}, () => {});
      cb(err);
    }
  });
  function receive(m) {
    if (m.id !== id) return;
    if (m.close) stream.destroy();
    else stream.push(m.bytes);
  }
  peer.on('message', receive);
  return stream;
}

if (process.send) {
  let count = 0;
  net.connect = ({path}) => {
    const id = ++count, stream = streamFor(process, id);
    process.send({id, path, connect: true});
    return stream;
  };
  syncBuiltinESMExports();
} else {
  const {StandIn} = await import('../ds-vault/scripts/stand-in-host.mjs');
  const hosts = new Map();
  StandIn.prototype.listen = async function () {
    hosts.set(this.path, this);
    this.server = {close: () => hosts.delete(this.path)};
  };
  const {spawn} = child;
  child.spawn = (program, args, opts) => {
    const p = spawn(program, ['--import', import.meta.url, ...args],
      {...opts, stdio: [...opts.stdio, 'ipc'], serialization: 'advanced'});
    p.on('message', m => {
      if (!m.connect) return;
      const stream = streamFor(p, m.id);
      const host = hosts.get(m.path);
      if (host) host.serve(stream);
      else stream.destroy();
    });
    return p;
  };
  syncBuiltinESMExports();
  const caller = process.argv[2] === 'caller';
  const driver = caller ? 'test-caller.mjs' : 'test-mcp.mjs';
  const example = caller ? './service-caller-adapter.mjs' : '../ds-vault/examples/mcp_server.mjs';
  console.log(driver + ' regression with IPC pipes. Unix socket transport remains untested.');
  process.argv = [process.execPath, driver, '--', process.execPath,
    fileURLToPath(new URL(example, import.meta.url)), ...process.argv.slice(3)];
  await import('../ds-vault/scripts/' + driver);
}
