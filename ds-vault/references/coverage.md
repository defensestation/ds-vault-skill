# Every feature, its rule and its test

Use this list to plan a complete product and to write the final report. Copy it into the report and mark each row as built and passed, built without a test, or not built. The proof column names a file in the `proofs` folder of the `ds-vault-contracts` repository. **A proof covers the rule, not your code.**

## Client

| Feature | Format | Instructions | Test | Proof |
|---|---|---|---|---|
| All clients handling secrets | [Runtime](../format/core/runtime.md) | [Review](review.md) | Target tests and `check-runtime.mjs` for each build | RuntimeProtection (abstract policy and lifetime only) |
| Verify accessible items and return inventory | [Core](../format/core/README.md) | [Client](client.md#narrow-client-tests) | `test-client.mjs --group core` | CloudVault, Backend |
| Edit one application secret while preserving other entries | [Saves](../format/core/storage.md#register) | [Client](client.md#narrow-client-tests) | `test-save.mjs --group secrets` | No mixed-edit proof |
| Exchange a vault across implementations, recover and re-enroll | 5, 6, 8, 10–12 | [Interoperability](../conformance/interop.md) | `test-interop.mjs` with two or three app commands | No implementation-level proof |
| Read a vault, follow its history, refuse rollbacks and splits | 1 to 6, 11 | [client.md](client.md) | `test-client.mjs` | CloudVault, Backend |
| Both encryption methods for every sealed key | 1 | [client.md](client.md) | `test-client.mjs`, `test-features.mjs` | Hybrid |
| Password and device secret, kits, extra locks | 7, 8 | [client.md](client.md) | `test-client.mjs`, `test-app.mjs` | Unlock |
| Default fingerprint or security-key verification | 7 | [Default unlock](client.md#default-unlock) | Manual hardware checks, including cancellation and offline unlock | None |
| Software device secret with consent, refusal to downgrade an enrolled device | 7 | [Default unlock](client.md#default-unlock) | `test-app.mjs`, manual storage and enrollment checks | None |
| Add, edit, rename, delete, restore from the trash | 5, 6, 12 | [client.md](client.md) | `test-save.mjs`, `test-team.mjs` | Deletion, Maintenance |
| Folders | 5 | [features.md](features.md) | `test-save.mjs` | Collections |
| Files | 5 | [client.md](client.md) | `test-app.mjs` | Attachment |
| Unclear saves, locking, lost cache, activity log | 5, 12 | [client.md](client.md) | `test-app.mjs` | Waiting, Aftermath |
| Offline reading, drafts and conflicts on reconnect | 12 | [client.md](client.md#working-offline) | `test-app.mjs`, `test-team.mjs` | None |
| Restore on a new computer with the kit | 8 | [client.md](client.md) | `test-app.mjs` | Continuity |
| One-time codes | 5 | [features.md](features.md) | `test-features.mjs --group codes`, `test-save.mjs`, `test-connect.mjs` | None |
| Passkeys | 5 | [features.md](features.md) | `test-features.mjs --group passkeys`, `test-save.mjs`, `test-connect.mjs` | Passkey |
| Website data with passkeys (`credBlob`, `largeBlob`) | 5, `connect.md` | [features.md](features.md#passkeys) | `test-save.mjs`, `test-connect.mjs` | Passkey |
| Confirming a payment with a passkey | 5, `connect.md` | [features.md](features.md#passkeys) | `test-connect.mjs` with made-up requests. No browser or bank. | Passkey |
| Cards, addresses and identity documents | 5, `connect.md` | [features.md](features.md#cards-addresses-and-documents) | `test-save.mjs`, `test-connect.mjs` | None |
| Send one item | 9 | [features.md](features.md) | `test-features.mjs --group sharing` | KeySharing, Exchange |
| Share with people: cards, letters, updates, ending a share | 5, 9 | [features.md](features.md#sharing-with-people) | `test-features.mjs --group letters`, then two apps in `test-share.mjs` | Letters |
| Drops, where parcels wait | 9 | [server.md](server.md#drops) | `test-server.mjs`, `test-share.mjs` (also in a folder) | None |
| Several devices, a family or a team | 10 | [changes.md](changes.md) | `test-team.mjs`, `test-change.mjs` | Continuity, Handover |
| Members who can only read | 6, 10 | [changes.md](changes.md#members-who-can-only-read), [server.md](server.md) | `test-change.mjs`, `test-team.mjs`, `test-server.mjs`, `test-client.mjs` | Readers |
| Shut a device out with a new root | 6 | [changes.md](changes.md) | `test-team.mjs`, `test-change.mjs` | Handover, Aftermath |
| Add, change or replace recovery and approval keys | 6 | [changes.md](changes.md) | `test-change.mjs` | Continuity, Approvers |
| Block recovery if a required source box cannot be verified | 6, 8, 12 | [Complete recovery](../format/protocols/recovery.md#complete-recovery) | `test-app.mjs`, `test-change.mjs` | Continuity, assuming authenticated links and accurate storage observations |
| Delegate, split or remove administrative roles | 6, action 14 | [changes.md](changes.md) | `test-change.mjs`, `test-client.mjs` | Approvers (role assignments) |
| Family recovery with 2 of 3 trustees | 6, 8 | [features.md](features.md) | `test-features.mjs --group people`, `test-change.mjs` | Trustees |
| Business recovery with 3 of 5 trustees | 6, 8 | [features.md](features.md) | `test-features.mjs --group people`, `test-change.mjs` | Trustees (part coverage and reconstruction) |
| Freeze, move the register, change storage, accept a loss, clean up | 6, 12 | [changes.md](changes.md) | `test-change.mjs` | Continuity, Aftermath, Maintenance |
| Several stores at once: add, remove, copy, repair | 12 | [changes.md](changes.md) | `test-team.mjs`, `test-save.mjs` | Continuity, Maintenance, Places |
| Permissions and one-use approvals for applications and agents | 5 | [features.md](features.md) | `test-features.mjs --group applications`, `test-save.mjs` | CloudVault, Approvals |
| Services: secrets, signing, data keys | `services.md` | [services.md](services.md) | `test-service.mjs` for the host, `test-caller.mjs` for the service | Approvals |
| Changing a password on a schedule | `services.md` | [services.md](services.md) | `test-service.mjs` | Rotation |
| Temporary logins for databases and clouds | `services.md` | [services.md](services.md#temporary-logins) | `test-service.mjs` with a made-up provider. Real connectors have none. | Leases |
| Web requests that the host makes, so an agent never sees the password | `services.md` | [agents.md](agents.md) | `test-service.mjs` with a made-up website, `test-save.mjs` for the rules | Requests |
| An agent asks a person for one exact request | `services.md` | [agents.md](agents.md#3-the-persons-app) | `test-service.mjs`, `test-features.mjs --group questions` | Asking |
| MCP server for AI agents | `services.md` | [agents.md](agents.md#4-the-mcp-server) | `test-mcp.mjs` with a made-up host | Requests, Asking |
| Browser extension | `connect.md` | [extension.md](extension.md) | `test-connect.mjs`, then by hand with `test-site.mjs` | Passkey |

## Server and storage

| Feature | Format | Instructions | Test | Proof |
|---|---|---|---|---|
| Boxes and register on any service | 12 | [backend.md](backend.md) | `test-backend.mjs` | Backend, CloudVault |
| Own server with one login per device | 12 | [server.md](server.md) | `test-server.mjs` | Backend |
| Mirrors | 12 | [server.md](server.md) | `test-features.mjs --group witnesses` | Backend |
| Witnesses | 12 | [server.md](server.md) | `test-features.mjs --group witnesses` | Backend |
| Hiding activity, with a relay | 13 | [server.md](server.md) | `test-features.mjs --group hiding` | Rounds |

## Not something to build

- **One-time pads.** The format has no place for them. If someone asks, say that the two encryption methods and the extra lock are what the format offers. **A one-time pad isn't a one-time code.** The codes are the six digits that websites ask for.
- **The other models in the proofs folder,** such as Protocol, Runtime, Journal and Lifecycle. The models in the tables above build on them. There is nothing separate to build.
- **Company-wide sign-on, and rights for one folder.** Not in the format. Everyone in a shared vault can read all of it. Use one vault for each group.

## What no test here can show

The words on screen, who really holds which key, real clocks, real networks, real websites, other people's phones, and whether the program is secure. Each tester ends with notes that say what it left out. Put them in the report.
