// Tests a storage connector against section 12 of the format.
//   node test-backend.mjs --role both|boxes|register [--rounds 10] -- <program> [arguments]
// Use an empty test location. It writes made-up data and needs no vault key.
import {randomBytes} from 'node:crypto';
import {ask, b64, finish, need, options, sha384, suite, un} from './common.mjs';

const {flags, command} = options(process.argv.slice(2)), role = flags.role ?? 'both', rounds = Number(flags.rounds ?? 10);
if (!command.length || !['both', 'boxes', 'register'].includes(role) || !(rounds >= 3)) {
  console.error('usage: node test-backend.mjs --role both|boxes|register [--rounds 10] -- <program> [arguments]');
  process.exit(2);
}
const {test, results} = suite(), notes = [];
const call = (op, more, how) => ask(command, {op, ...more}, how);
const vault = () => randomBytes(32).toString('hex');
const tip = n => { const x = Buffer.alloc(56); x.writeBigUInt64BE(BigInt(n)); randomBytes(48).copy(x, 8); return x; };
const box = n => { const bytes = randomBytes(n); return {address: sha384(bytes).toString('hex'), bytes}; };
const value = a => {
  need(a.value !== undefined, 'expected a value, got ' + JSON.stringify(a).slice(0, 120));
  const x = un(a.value);
  need(x.length === 64, `register value has ${x.length} bytes, not 64`);
  return {slot: x.readBigUInt64BE(0), tip: x.subarray(8)};
};
const refused = a => need(a.refused === true && a.value === undefined, 'should have been refused, got ' + JSON.stringify(a).slice(0, 120));
const is = (a, slot, t, why) => { const v = value(a); need(v.slot === BigInt(slot), `${why}: slot is ${v.slot}, not ${slot}`); need(v.tip.equals(t), why + ': wrong tip'); };

if (role !== 'register') {
  const register = vault();
  for (const n of [4096, 65536, 1048576]) await test(`box of ${n} bytes comes back unchanged`, async () => {
    const x = box(n);
    need((await call('box-put', {register, address: x.address, bytes: b64(x.bytes)})).ok === true, 'put failed');
    need(un((await call('box-get', {register, address: x.address})).bytes).equals(x.bytes), 'other bytes came back');
  });
  await test('storing the same box again is harmless', async () => {
    const x = box(4096), put = () => call('box-put', {register, address: x.address, bytes: b64(x.bytes)});
    need((await put()).ok === true && (await put()).ok === true, 'second put failed');
    need(un((await call('box-get', {register, address: x.address})).bytes).equals(x.bytes), 'other bytes came back');
  });
  await test('a missing box is reported as missing', async () => need((await call('box-get', {register, address: box(16).address})).missing === true, 'expected {"missing": true}'));
  await test('wrong bytes never replace a good box', async () => {
    const x = box(4096);
    await call('box-put', {register, address: x.address, bytes: b64(x.bytes)});
    refused(await call('box-put', {register, address: x.address, bytes: b64(randomBytes(4096))}));
    need(un((await call('box-get', {register, address: x.address})).bytes).equals(x.bytes), 'the good box was replaced');
  });
  await test('wrong bytes are refused at a new address', async () => {
    const x = box(4096);
    refused(await call('box-put', {register, address: x.address, bytes: b64(randomBytes(4096))}));
    need((await call('box-get', {register, address: x.address})).missing === true, 'they were stored');
  });
  await test('an address that is not a digest is refused', async () => {
    for (const address of ['../register', 'A'.repeat(96), '', 'ab/../../x']) refused(await call('box-put', {register, address, bytes: b64('x')}));
  });
  await test('many devices can store boxes at once', async () => {
    const xs = Array.from({length: 8}, () => box(16384));
    await Promise.all(xs.map(x => call('box-put', {register, address: x.address, bytes: b64(x.bytes)})));
    for (const x of xs) need(un((await call('box-get', {register, address: x.address})).bytes).equals(x.bytes), 'a box was lost');
  });
  await test('a crash while storing never leaves a damaged box', async () => {
    for (let i = 0; i < rounds; i++) {
      const x = box(1048576);
      await call('box-put', {register, address: x.address, bytes: b64(x.bytes)}, {killAfter: 5 + 12 * i});
      const got = await call('box-get', {register, address: x.address});
      need(got.missing === true || un(got.bytes).equals(x.bytes), 'a damaged box was returned');
      need((await call('box-put', {register, address: x.address, bytes: b64(x.bytes)})).ok === true, 'could not store it again');
      need(un((await call('box-get', {register, address: x.address})).bytes).equals(x.bytes), 'still damaged after storing it again');
    }
  });
}

if (role !== 'boxes') {
  const create = (register, t) => call('register-create', {register, tip: b64(t)}), read = register => call('register-read', {register});
  const swap = (register, slot, t, how) => call('register-swap', {register, slot: String(slot), tip: b64(t)}, how);
  await test('a register that was never made is missing', async () => need((await read(vault())).missing === true, 'expected {"missing": true}'));
  await test('the first value has slot 1 and stays', async () => {
    const r = vault(), t = tip(1);
    is(await create(r, t), 1, t, 'create');
    is(await read(r), 1, t, 'read');
  });
  await test('a register is created only once', async () => {
    const r = vault(), t = tip(1);
    await create(r, t);
    refused(await create(r, tip(1)));
    is(await read(r), 1, t, 'after the second create');
  });
  await test('a swap adds one to the slot', async () => {
    const r = vault(), t = tip(2), u = tip(3);
    await create(r, tip(1));
    is(await swap(r, 1, t), 2, t, 'swap');
    is(await swap(r, 2, u), 3, u, 'next swap');
    is(await read(r), 3, u, 'read');
  });
  await test('a swap from an old, future or zero slot changes nothing', async () => {
    const r = vault(), t = tip(2);
    await create(r, tip(1)); await swap(r, 1, t);
    for (const slot of [0, 1, 3, '18446744073709551615']) refused(await swap(r, slot, tip(9)));
    is(await read(r), 2, t, 'read');
  });
  await test('a swap never creates a missing register', async () => {
    const r = vault();
    for (const slot of [0, 1]) { const a = await swap(r, slot, tip(1)); need(a.missing === true || a.refused === true, 'it was accepted'); }
    need((await read(r)).missing === true, 'the register was created');
  });
  await test('a tip of the wrong size is refused', async () => {
    const r = vault(), t = tip(1);
    await create(r, t);
    for (const n of [0, 55, 57, 64]) refused(await swap(r, 1, randomBytes(n)));
    refused(await create(vault(), randomBytes(55)));
    is(await read(r), 1, t, 'read');
  });
  await test('two vaults never touch each other', async () => {
    const a = vault(), b = vault(), t = tip(1), u = tip(1);
    await create(a, t); await create(b, u); await swap(a, 1, tip(2));
    is(await read(b), 1, u, 'the other vault');
  });
  await test(`one winner when 6 devices create at once, ${rounds} times`, async () => {
    for (let i = 0; i < rounds; i++) {
      const r = vault(), tips = Array.from({length: 6}, () => tip(1)), xs = await Promise.all(tips.map(t => create(r, t)));
      const won = xs.flatMap((x, j) => x.value === undefined ? [] : [j]);
      need(won.length === 1, `${won.length} devices were told they won`);
      is(await read(r), 1, tips[won[0]], 'the winner');
    }
  });
  await test(`one winner when 6 devices swap at once, ${rounds} times`, async () => {
    const r = vault();
    await create(r, tip(1));
    for (let slot = 1; slot <= rounds; slot++) {
      const tips = Array.from({length: 6}, () => tip(slot + 1)), xs = await Promise.all(tips.map(t => swap(r, slot, t)));
      const won = xs.flatMap((x, j) => x.value === undefined ? [] : [j]);
      need(won.length === 1, `${won.length} devices were told they won`);
      xs.forEach((x, j) => { if (j !== won[0]) refused(x); });
      is(await read(r), slot + 1, tips[won[0]], 'the winner');
    }
  });
  await test('a crash during a swap leaves the old value or the new one', async () => {
    const r = vault();
    let slot = 1, now = tip(1);
    await create(r, now);
    for (let i = 0; i < rounds * 2; i++) {
      const next = tip(slot + 1);
      await swap(r, slot, next, {killAfter: 5 + 7 * i});
      const v = value(await read(r));
      if (v.slot === BigInt(slot)) need(v.tip.equals(now), 'the tip changed and the slot did not');
      else { need(v.slot === BigInt(slot + 1) && v.tip.equals(next), 'a mixed value was left behind'); slot++; now = next; }
      const after = tip(slot + 1);
      is(await swap(r, slot, after), slot + 1, after, 'next swap after a crash');
      slot++; now = after;
    }
  });
}
notes.push('Every request ran in a new process on this computer. Test again from two computers before relying on a register.',
  'Not tested: a service that shows old data, rolls back, or fails for a long time. Clients must notice those themselves.',
  'A pass shows that the connector follows section 12. It does not show that a service is private, available or safe.');
finish(`Backend, role ${role}`, results, notes);
