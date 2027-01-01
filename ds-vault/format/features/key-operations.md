# Signing: `sign` and `public`

Apply the [service session and host checks](../protocols/services.md#what-the-host-checks) and [permission rules](../features/permissions.md) before these operations.

The key is a value of [type 6](../core/objects.md#item), and it never leaves the host. The host signs the message itself, not a digest that the service made, with the algorithm of the key:

| Key | Signature |
|---|---|
| ES256 | ECDSA on P-256 with SHA-256, DER |
| Ed25519 | Ed25519 |
| RS256 | RSA PKCS #1 v1.5 with SHA-256 |
| ML-DSA-44, ML-DSA-65, ML-DSA-87 | Pure ML-DSA with an empty context |

- A message has at most 40,000 bytes. For something larger, sign a short text that holds its digest.
- A standing permission signs **anything** the service sends. For a release or a payment, use one-use approvals.
- `public` lists the keys with state 1, 2 and 3 and their public keys as SubjectPublicKeyInfo. The **key ID** is the first 16 bytes of `HASH("key-id", private value)`.

### Encrypting: `data-key` and `decrypt`

The service encrypts its own data with a data key and stores the wrapped key beside it. The key that wraps is a value of [type 7](../core/objects.md#item) and never leaves the host.

```
data key    = 32 random bytes from the host
prefix (56) = "VLTW" ‖ 0x01 ‖ 0x00 ‖ suite ‖ 0x00 ‖ item ID(32) ‖ key ID(16)
wrapped     = prefix ‖ salt(32) ‖ SEAL(wrapping key, "data-key", salt, prefix ‖ HASH("context", context), data key)
```

- `context` is up to 1,024 bytes that say what the data is, such as `orders/2026`. The same bytes are needed again to decrypt. They aren't secret, and they aren't stored in the wrapped key.
- `decrypt` refuses a wrapped key for another item or context. It looks for the key ID among the values with state 2 and 3.
- **Never delete an old value of type 7** while data that it protects still exists. Without it, that data is lost.

[Format index](../README.md)
