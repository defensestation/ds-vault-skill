// A made-up host for the testers of the service's side. It speaks
// format/services.md over a local socket and holds no vault. answer(q) decides
// what it says. fault changes one thing about how it says it.
import {createCipheriv, createPrivateKey, createPublicKey, diffieHellman, generateKeyPairSync, randomBytes} from 'node:crypto';
import {createServer} from 'node:net';
import {readFileSync} from 'node:fs';
import {need} from './common.mjs';

export class StandIn {
  constructor(R, code, path) { Object.assign(this, {R, c: R.connection(code), path, hellos: [], asked: [], faults: [], problems: [], fault: null, answer: () => ({refused: 'denied'})}); this.open = new Set(); }
  listen() { return new Promise((done, fail) => { this.server = createServer(s => this.serve(s)).on('error', fail).listen(this.path, done); }); }
  close() { for (const s of this.open) s.destroy(); this.server.close(); }
  cut() { for (const s of this.open) s.destroy(); }
  // The host's half of ENCAP, with OpenSSL.
  encap(key) {
    const {R} = this, [out, ct] = [R.tmp(), R.tmp()], spki = R.der(0x30, R.cat(Buffer.from('300b0609608648016503040403', 'hex'), R.der(0x03, R.cat([0], key.subarray(0, 1568)))));
    R.ssl('pkeyutl', '-encap', '-pubin', '-keyform', 'DER', '-inkey', R.tmp(spki), '-secret', out, '-out', ct); const e = generateKeyPairSync('x25519');
    const kem = R.cat(readFileSync(ct), e.publicKey.export({format: 'der', type: 'spki'}).subarray(-32)), s2 = diffieHellman({privateKey: e.privateKey, publicKey: createPublicKey({key: R.cat(R.x25519Public, key.subarray(1568)), format: 'der', type: 'spki'})});
    return [R.kdf(R.cat(readFileSync(out), s2), 'hybrid', R.digest(R.cat(kem, key)), 32), kem];
  }
  frame(key, kind, n, plain) { const {R, c} = this, prefix = R.cat(R.serviceHeader(kind), c.id, R.u64(n)), k = R.kdf(key, 'frame', R.digest(R.cat(R.u32(8), R.u64(n), prefix)), 44), x = createCipheriv('aes-256-gcm', k.subarray(0, 32), k.subarray(32)); x.setAAD(prefix); return R.cat(prefix, x.update(plain), x.final(), x.getAuthTag()); }
  serve(s) {
    const {R, c} = this; let got = Buffer.alloc(0), keys, n = 0, last, busy = Promise.resolve(); this.open.add(s); s.on('close', () => this.open.delete(s)); s.on('error', () => {});
    const send = x => s.write(R.cat(R.u32(x.length), x));
    const take = async x => {
      if (!keys) {
        need(x.length === 1656 && R.same(x.subarray(0, 24), R.cat(R.serviceHeader(5), c.id)), 'the hello does not fit the format'); this.hellos.push(x);
        const [secret, kem] = this.encap(x.subarray(56)), welcome = R.cat(R.serviceHeader(6), c.id, randomBytes(32), kem), k = R.kdf(R.cat(this.fault === 'stranger' ? randomBytes(32) : c.key, secret), 'service', R.digest(R.cat(x, welcome)), 64);
        keys = {toHost: k.subarray(0, 32), toService: k.subarray(32)}; if (this.fault === 'stranger') this.blind = true; return send(welcome);
      }
      n++; if (this.fault === 'stranger') return send(this.frame(keys.toService, 8, n, R.cat(R.u32(11), '{"ok":true}', Buffer.alloc(1009)))); // it can't read, so it guesses
      const q = R.openFrame(c, keys.toHost, 7, n, x); this.asked.push(q); const quiet = q.op === 'status', a = quiet ? {ok: true, locked: false} : await this.answer(q);
      const f = quiet ? null : this.fault; if (f === 'drop') return s.destroy(); if (f === 'again' && last) return send(last);
      const json = Buffer.from(JSON.stringify(a)), plain = R.cat(R.u32(json.length), json, Buffer.alloc((1024 - (4 + json.length) % 1024) % 1024)); if (f === 'dirty') plain[plain.length - 1] = 1;
      const y = this.frame(f === 'mirror' ? keys.toHost : keys.toService, 8, f === 'skip' ? n + 1 : n, plain); if (f === 'alter') y[40] ^= 1; last = y; send(y);
    };
    s.on('data', x => { got = R.cat(got, x); while (got.length >= 4 && got.length >= 4 + got.readUInt32BE(0)) { const m = got.subarray(4, 4 + got.readUInt32BE(0)); got = got.subarray(4 + m.length); busy = busy.then(() => take(m)).catch(e => { this.problems.push(e.message); s.destroy(); }); } });
  }
}
