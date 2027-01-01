# Test different clients on one vault

Use this optional suite when two or three independently built apps support the same operations. It tests their ability to exchange encrypted records, history, pairing messages and recovery material. It does not prescribe an SDK, engine, programming language or production API. Run the individual client, save, app and team suites as well.

## Run the suite

Use Node 20+ and OpenSSL 3.5+. Substitute actual test adapter commands. From the contracts root run

```sh
node conformance/scripts/test-interop.mjs -- ./app-a -- python3 app_b.py -- node app-c.mjs
```

From an installed skill folder run

```sh
node scripts/test-interop.mjs -- ./app-a -- python3 app_b.py -- node app-c.mjs
```

Each standalone `--` starts another command. Arguments go directly to the process. With two commands, C runs the first implementation in another installation. Identical commands are rejected. Changing an argument or wrapping one engine twice does not demonstrate independent implementations.

Use only trusted test programs in an isolated environment without real credentials. The harness supplies fresh synthetic values, a private state directory, a cache, a password and a simulated device secret for each installation. Only the [folder backend](../format/backends/folder-git.md) is shared. Separate directories are not an OS sandbox. The harness removes its temporary tree at the end.

## What happens

1. A creates an empty vault with kit recovery, confirms the sheets and saves a login.
2. A enrolls B. B saves an application secret. A syncs and enrolls C.
3. C changes the login password. A syncs and reads the new password and B's secret.
4. A clean installation of B restores from the original sheets and location, confirms replacement sheets and commits [recovery](../format/protocols/recovery.md#restoring-with-a-kit). This changes the root and blocks all three original devices.
5. Each old installation tries to sync and write. Each must refuse and leave the register unchanged. B pairs fresh installations of A and C using the replacement keys.
6. All three read both values. After any activity saves, a final sync must report the same accepted tip and owner record digest on each installation.

At each handoff the verifier follows the [signed history](../format/core/history.md) from its previous checkpoint, checks the signer and administrative action, opens the linked boxes and compares the stored items. Names are unique in this scenario. A refusal, unsupported step, unexpected write, missing result or timeout fails the run. Later steps are skipped after the first failure.

## Test adapter

Each invocation reads one JSON object on stdin, writes one on stdout and exits. Restart between requests. Keep persistent state only in the supplied directories. Use base64 for bytes. Never log keys, values, sheets or messages.

The request uses the existing app interface with `op: "app"`, `interop: 1`, paths `state`, `cache`, `storage`, strings `password`, `deviceSecret`, decimal seconds `now` and an array `steps`. Return one element of `results` per step, including refusals. Each includes boolean `ok`, state `none`, `locked` or `open`, boolean `saving` and, while open, `items` listing item names. Report actual product results. Put verification, storage and authorization in the app itself.

| Step | Input and response |
|---|---|
| `create` | Start with one folder register, a normal locker, kit recovery and the approvals for enrollment. Return the displayed `vault` ID, two `halves` and `keys` as an array of objects containing `seed` or a simulated security key's `publicKey` and its test fields. |
| `finish` | With `typed: "right"`, confirm the displayed kit and keys. Commit and open the vault. |
| `unlock` | Use this installation's password and device secret. |
| `sync` | Verify storage. On success return the accepted `tip` (56 bytes) and `recordDigest` (48 bytes) from the app's own verified state. An offline or pending result cannot establish agreement. |
| `add` | Save a login with `name`, `username`, `password` and destination `host`. |
| `edit` | Change the login identified by `name` using `set.password`. |
| `show` | With `name` and `times: 1`, return the current `password` to the tester. |
| `add-secret` | Save a kind 2 [item](../format/core/objects.md#item) using `name`, destination `host` and binary `value` as the current type 5 field labelled Current. |
| `show-secret` | Return the current binary `value` for `name` to the tester. |
| `restore` | Start on a clean device with the supplied `vault` and `register` IDs, `halves` and `keys`. Return the same vault ID and replacement sheets as in create. Wait for finish. |

### Pairing across implementations

The harness relays the existing `message` string unchanged between app steps. Use a JSON string with these fields for this test. Encode CBOR objects as base64 bytes. Each `scan` simulates a separate trusted camera channel. Keep it out of network traffic and storage. Follow the [pairing checks](../format/protocols/devices.md) and [approval rules](../format/core/history.md#plans-and-approvals).

| Sender and step | Message to the other installation |
|---|---|
| New device runs `join` with `name` | `name`, `scan` (QR code 1), `signingKey` and `kemKey` |
| Sponsor runs `add-device` with `message` and `keys` | `scan` (QR code 2) and `plan` (enrollment plan bytes) |
| New device runs `continue` with `message` | `approval` (CBOR approval array for `plan/joining`) |
| Sponsor runs `continue` with `message` | After committing enrollment, `pairing` (signed pairing message) and `location` ([location card](../format/core/storage.md#location-card)) |
| New device runs `continue` with `message` | Return `done: true` with the vault open and saving enabled. |

The adapter may simulate scans locally. Never use this combined test envelope as a network protocol. The harness checks the signed enrollment and the receiving app's behavior. It cannot check real camera handling or establish that the adapter used the product's internals.

## Report the result

Record the contracts revision, implementation names and builds, shared code, role assignment, commands with sensitive paths removed, counts and first failure. Rerun with roles exchanged before claiming the reverse direction. A pass covers just these operations and builds. A run with one codebase or scripted responses is a harness test. If a second implementation is unavailable, report **independent interoperability untested**.
