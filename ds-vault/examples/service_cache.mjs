// Local service memory only. No persistent key, file or vault format.
// Web Crypto enforces non-exportability through its API. The key and the
// process using it still need protection from privileged memory access.
import {randomBytes, webcrypto} from 'node:crypto';
import {serialize, deserialize} from 'node:v8';

const {subtle} = webcrypto;
const params = (item, until, iv) => ({
  name: 'AES-GCM', iv, additionalData: Buffer.from(JSON.stringify(['service-cache', item, until]))
});

export async function sealValues(item, until, values) {
  const key = await subtle.generateKey({name: 'AES-GCM', length: 256}, false, ['encrypt', 'decrypt']);
  const iv = randomBytes(12);
  const bytes = serialize(values);
  // Web Crypto copies the input before returning the encryption promise.
  // Clear our serialized copy without waiting for the operation to finish.
  let pending;
  try { pending = subtle.encrypt(params(item, until, iv), key, bytes); }
  finally { bytes.fill(0); }
  return {key, iv, until, ciphertext: Buffer.from(await pending)};
}

export async function openValues(item, {key, iv, until, ciphertext}) {
  const bytes = Buffer.from(await subtle.decrypt(params(item, until, iv), key, ciphertext));
  try {
    // Copy out of the unsealed record. A returned buffer must never expose
    // the rest of the record or a shared allocation pool via its .buffer.
    const values = deserialize(bytes);
    return Object.fromEntries(Object.entries(values).map(([label, value]) => {
      const copy = Buffer.alloc(value.length);
      value.copy(copy);
      value.fill(0);
      return [label, copy];
    }));
  } finally {
    bytes.fill(0);
  }
}
