# Hosted service

| Request | Meaning |
|---|---|
| `PUT /boxes/<96 hex>` | Store a box. Refuse it if the digest differs. |
| `GET /boxes/<96 hex>` | Return a box, or 404 |
| `GET /registers/<64 hex>` | Return the 64-byte value, or 404 |
| `PUT /registers/<64 hex>` | Body is a 56-byte tip, with `If-Match: "<slot in decimal>"`. Use `If-None-Match: *` to create it. Return the new 64-byte value, or 412 if the slot differs. |
| `DELETE /boxes/<96 hex>` | *Optional.* Remove a box, for the [clean-up rules](../core/history.md#cleaning-up-boxes) |

- **Login.** Each request has `Authorization: Bearer <token>`. A token is at least 32 random bytes, belongs to one device and one vault, and can be revoked by itself. Store only its digest. Answer 401 without a valid one. A vault is one register and its boxes, so the same box in two vaults is stored for each.
- **Nothing about others.** Answer 404 for a box or register of another vault, exactly as if it didn't exist.
- **Registers.** Compare and replace in one step. Answer 428 if a `PUT` has no condition, 400 if the tip isn't 56 bytes, 404 for a swap where nothing exists, and 405 for `DELETE`. Send the slot as the ETag, in quotes, with each value.
- **Boxes.** The address is the digest of the body. Answer 422 if it isn't, and 413 above 16 MiB. Storing the same box again succeeds and changes nothing, unless the stored copy no longer fits its address. Then replace it, so that a client can repair it. Never replace a good box.
- **Deleting.** A stolen login can delete too. Keep a deleted box for at least 30 days where the operator can bring it back, and say so in the terms.
- **Durable before the answer.** A success means that the bytes survive a crash.
- **Caches.** Send `Cache-Control: no-store` with every answer.
- **Use TLS,** and never write tokens to a log. Keep other logs short and few.

A service may also check entries itself, but then it must be able to read them, and clients still check everything.

[Format index](../README.md)
