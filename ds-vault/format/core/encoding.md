# 1. Conventions

- All integers are unsigned and big-endian. `u32` is 4 bytes and `u64` is 8.
- `‖` joins bytes. `zero(n)` is n zero bytes.
- Unless a field specifies a different size or derivation, an **ID** is 32 random bytes. A **digest** is 48 bytes, from SHA-384.
- **Times** are whole minutes since 1970-01-01 UTC, except where a field says seconds.
- **Text** is UTF-8 in Unicode NFC. Reject invalid UTF-8.
- Random values come from the operating system's cryptographic generator.

### CBOR

Structured data uses CBOR with the [core deterministic encoding](https://www.rfc-editor.org/rfc/rfc8949#section-4.2.1): shortest lengths, definite lengths and map keys in ascending order. Map keys are unsigned integers. Preserve all 64 bits of a key, including in optional extensions. Never round a key through a floating-point number. Only unsigned integers, byte strings, text, arrays, maps, `true` and `false` are allowed.

A reader must reject duplicate keys, trailing bytes, any other type and any encoding that isn't the deterministic one. Nesting deeper than 8 levels is refused.

**Unknown fields.** Keys 1–63 belong to this document. Refuse an unknown key in that range. Keys 64 and above are optional extensions. Ignore an unknown one when reading, and keep it unchanged when rewriting. A client that can't keep it must not rewrite that object.

### Suite 1

| Purpose | Algorithm |
|---|---|
| Digest | SHA-384 |
| Key derivation | HKDF-SHA-384, [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) |
| Encryption | AES-256-GCM, 12-byte nonce, 16-byte tag |
| Key establishment | ML-KEM-1024, [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), **and** X25519, [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748), always together |
| Signatures | ML-DSA-87, [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), with a context string |
| Password hashing | Argon2id version 1.3, [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106) |

Refuse any other suite number unless the owner approved it.

### Helper functions

```
KDF(key, label, context, n) = HKDF-SHA-384(ikm = key, salt = empty,
                              info = "vaults/cloud/1/" ‖ label ‖ 0x00 ‖ context, length = n)

HASH(label, data)           = SHA-384("vaults/cloud/1/" ‖ label ‖ 0x00 ‖ data)

SEAL(key, label, salt, aad, plaintext):
    bound     = SHA-384(u32(length of salt) ‖ salt ‖ aad)
    k ‖ nonce = KDF(key, label, bound, 44)              k is 32 bytes, nonce is 12
    return AES-256-GCM(k, nonce, aad, plaintext)        ciphertext, then the 16-byte tag

SIGN(secret key, purpose, message) = ML-DSA-87 over message,
                              context string "vaults/cloud/1/" ‖ purpose
```

Every `SEAL` uses a fresh random 32-byte salt, or another input that is never repeated under the same key. The nonce is derived, so a writer never chooses one. Hashing `salt` and `aad` first keeps the HKDF input short, because common libraries refuse more than 1,024 bytes. Use hedged signing. Signatures are 4,627 bytes.

### Two methods for every sealed key

Deliveries, pairing and handovers seal a secret to one device's public key. Each uses both methods, so an attacker who breaks one still has to break the other.

```
KEM key (1,600) = ML-KEM-1024 encapsulation key(1,568) ‖ X25519 public key(32)
kem     (1,600) = ML-KEM-1024 ciphertext(1,568) ‖ one-time X25519 public key(32)

ENCAP(KEM key) returns (secret, kem):
    s1, first part of kem  = ML-KEM-1024 encapsulation to the first part of the KEM key
    e,  second part of kem = a fresh X25519 key pair
    s2                     = X25519(e, second part of the KEM key)
    secret                 = KDF(s1 ‖ s2, "hybrid", SHA-384(kem ‖ KEM key), 32)
```

The recipient gets `s1` by ML-KEM decapsulation and `s2` from its own X25519 private key and the one-time public key. It then derives the same secret.

- **Both parts are required.** Refuse a KEM key or `kem` of any other length. Never accept or offer one method alone.
- **Refuse an all-zero `s2`**, when sending and when receiving. It means that someone supplied a key that cancels X25519.
- Before using a KEM key, make the encapsulation key check in FIPS 203, section 7.2. A library may do this for you.
- Draw the two private keys independently, and use them for nothing else. Use each one-time key for one message, then erase it.
- An altered ML-KEM ciphertext doesn't cause an error. It gives an unrelated secret, so `SEAL` fails to open. Report both cases as the same failure.

The secret depends on both results, the whole message and the whole KEM key. [NIST SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final), section 4.6, approves deriving a key from several secrets when at least one comes from an approved method, and encourages combiners that keep the result secure when only one method is. Hashing the messages and keys as well follows the [IETF's general combiner](https://datatracker.ietf.org/doc/draft-irtf-cfrg-hybrid-kems/). This exact combination is ours, so it needs [review](../README.md#15-still-open).

**Signatures use ML-DSA-87 alone.** Breaking it would let someone forge approvals, saves and senders. It wouldn't open anything already sealed.

[Format index](../README.md)
