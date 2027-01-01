# Connect a storage service

Read section 12 of the format first. A backend is never trusted, so clients check everything it returns. It has one or both of these roles:

- **Box store:** keeps sealed files, each named by the SHA-384 digest of its bytes.
- **Register:** keeps one 64-byte value and replaces it only if nobody else has.

## Can this service be a register?

It needs one operation: *replace this value only if it is still the one I read*, done by the service in one step. Reading, comparing in your own code and then writing **is not enough**. Two devices would both think that they won, and one save would disappear.

| Service | Boxes | Register | How |
|---|---|---|---|
| Folder on one computer | Yes | Yes | A system lock, then write a new file and rename it |
| Amazon S3 | Yes | Yes | `If-None-Match: *` to create and `If-Match` to swap |
| Service that copies the S3 interface | Yes | Only if it passes | Some ignore the conditions without an error |
| GitHub or another Git host | Yes, small vaults | Yes | One commit on the commit you read, pushed without force |
| SQL database | Yes | Yes | `UPDATE ... WHERE slot = expected`, then check that one row changed |
| Key-value store | Yes | Only with a compare-and-set operation | Use that operation |
| Own server | Yes | Yes | The hosted service requests in section 12. See [server.md](server.md). |
| Dropbox, iCloud Drive and similar | Yes | **No** | Pair it with another register |
| Peer network such as IPFS | Yes, if copies are kept | **No** | Pair it with another register |

If the service isn't listed, read its current documentation for conditional writes and quote what you relied on. If it can't be a register, say so, build the box store, and suggest a register from the table.

## The adapter

Each request is one JSON object with `op` and `register`, the vault's register ID in hex. Bytes are base64 and slots are decimal text.

| Request | Answer |
|---|---|
| `box-put`: `address` (96 hex), `bytes` | `{"ok": true}`, or `{"refused": true}` if the digest or address is wrong |
| `box-get`: `address` | `{"bytes": ...}` or `{"missing": true}` |
| `register-read` | `{"value": ...}` with all 64 bytes, or `{"missing": true}` |
| `register-create`: `tip` (56 bytes) | `{"value": ...}` with slot 1, or `{"refused": true}` if it exists |
| `register-swap`: `slot`, `tip` | `{"value": ...}` with the next slot, `{"refused": true}` if the slot differs, or `{"missing": true}` |

For any other problem, exit with a non-zero code. Never answer `refused` for a network error, because the caller would treat it as a lost race. [examples/folder_backend.py](../examples/folder_backend.py) is a complete example that passes.

```sh
node scripts/test-backend.mjs --role both -- python3 examples/folder_backend.py
node scripts/test-backend.mjs --role boxes -- <your program>
```

## Build it

1. **Confirm the service and account.** Ask before creating anything. Use an empty test location.
2. **Boxes.** Check the digest before sending. Storing the same box twice is fine. Never let a partly written box be read.
3. **Create the register** with an operation that fails if it exists.
4. **Swap** with the service's own compare-and-replace operation.
5. **Lost replies.** After a timeout, read the register again. The swap may have worked. Report what is there now, and never send the swap again blindly.
6. **A register that has gone missing** is a warning, not something to recreate. This matters on S3, whose guide suggests uploading again after a 404.
7. **Access.** Private by default, one revocable login for each device, limited to this location. Forbid deleting the register where the service allows it.
8. **Run the test** against the real service, then from two computers at the same time.

## More than one at a time

A vault can use several box stores together, of different kinds, and the owner chooses how many must have every box. A good start is one server or bucket for the register and boxes, and a second store with another company. There is still **one** register. A register elsewhere can only be a [mirror](server.md). The app does the copying, checking and repairing, as described in [changes.md](changes.md). A connector stays simple and knows nothing about the others.

## Watch for

- An SDK that retries by itself can turn a win into a refusal. After any refusal that follows a retry, read the register and compare the tip.
- Caches in front of the service can return old values. Turn them off for the register.
- Names and logs. The service sees sizes, times and addresses. Don't add vault names, user names or device names.
- Services that keep old versions also keep deleted boxes. Tell the owner.

A pass doesn't show how the service behaves when it fails or lies. Clients handle that. Say so in the report.
