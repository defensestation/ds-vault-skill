# Connecting a service

Part of the [DS Vault format](../README.md). It uses the same suite, text rules and helper functions.

A **service** is a program that needs secrets without a person beside it, such as a web server, a build job or an AI agent. The **host** is the client that holds the root and answers it. This document defines how they talk, how keys are used without leaving the host, how a password is changed on a schedule, how a service gets a login that ends by itself, how the host makes a web request for it, and how it asks a person.

**A service never gets the root, a locker key or a list of items.** It asks for one item by its ID, and gets only what a [permission](../features/permissions.md#using-a-permission) in the vault allows.

## What each side trusts

- The host treats the service as possibly dishonest. What a service has read can't be taken back.
- The host must be a device that can save, and it is as sensitive as any device with the root. Run it apart from the services, with nothing else on it.
- Whoever carries the messages can block them. They can't read, change, repeat or invent one.
- **A service on another machine proves only that it holds its key.** Someone who copies the key can use it from elsewhere until the owner ends it. Prefer a host on the same machine, which can also check the program.

## Connecting a service once

1. The owner adds the service on the host, which shows a code: 20 random bytes, written as in [connecting a helper](connect.md#pairing). It works for ten minutes and for one service.
2. The code goes into the service's own secret storage, never into its source, image or command line. Both sides derive the connection ID and the connection key as in [connecting a helper](connect.md#pairing). They keep the key and erase the code.
3. The host adds an application to the vault with this measurement, at phase 1:

```
measurement = HASH("service", connection ID ‖ program digest)
```

The **program digest** is `DIGEST` of the program file that the host itself measured at the other end of a local connection, or 48 zero bytes if it can't. With zero bytes, say in the app: "This checks the key, not the program." A new program or a new code gives a new measurement, so the application starts again at phase 1 and loses its permissions.

Give each service its own code. Copies of one service may share one.

## Session

Messages travel over a local socket, or over TLS to another machine. Each one is sent as `u32(length) ‖ message`.

```
header(8)  = "VLTC" ‖ 0x01 ‖ kind ‖ suite ‖ 0x00
hello      = header(kind 5) ‖ connection ID(16) ‖ nonce(32) ‖ fresh KEM key(1,600)
secret, kem = ENCAP(that KEM key)
welcome    = header(kind 6) ‖ connection ID(16) ‖ nonce(32) ‖ kem(1,600)
keys (64)  = KDF(connection key ‖ secret, "service", DIGEST(hello ‖ welcome), 64)
             the first 32 bytes are for messages to the host, the last 32 for messages to the service
```

After that, messages have the form in [connecting a helper](connect.md#session), with kind 7 to the host and 8 to the service. The rules there on counts, padding, sizes and closing a session apply too.

- **The service makes a new KEM key for every session** and erases it once it has the keys. Someone who records the traffic and steals the connection key later still can't read it.
- A session lasts at most one hour. The host ends it at once when the application's phase or measurement changes.
- Limit new sessions for each address, because a hello costs the host some work.

## Requests

The body is one JSON object with exactly the fields listed. `item`, `context`, `message` and `wrapped`, and every value and key in an answer, are base64url without padding.

| `op` | Action | Other fields | Answer |
|---|---|---|---|
| `status` | None | None | `{"ok": true, "locked": false}` |
| `get` | 3 | `item` | `{"ok": true, "revision": "4", "fresh": 60, "values": [{"label", "type", "value"}]}` |
| `sign` | 4 | `item`, `message` | `{"ok": true, "key": key ID, "algorithm": "Ed25519", "signature"}` |
| `public` | 4 | `item` | `{"ok": true, "keys": [{"key", "algorithm", "publicKey", "state"}]}` |
| `data-key` | 6 | `item`, `context` | `{"ok": true, "key", "wrapped"}` |
| `decrypt` | 5 | `item`, `context`, `wrapped` | `{"ok": true, "key"}` |
| `login` | 12 | `item` | `{"ok": true, "name", "fresh": 3600, "values": [{"label", "type", "value"}]}` |
| `end` | None | `item`, `name` | `{"ok": true}` |
| `call` | 13 | `item`, `method`, `url`, `headers`, `body` | `{"ok": true, "status": 200, "headers", "body", "cut": false, "removed": 0}` |
| `ask` | None | `request`, `why` | `{"ok": true, "ask": ask ID}` |
| `asked` | None | `ask` | `{"ok": true, "state": "waiting"}` |

`name`, `method`, `url` and `why` are plain text, and `body` and `ask` are base64url. `headers` is an array of `[name, value]`. Those with an action, except `public`, may also carry `approval`, which is `{"number": "7", "nonce": ...}` for a one-use approval.

A refusal is `{"refused": reason}`:

| Reason | Meaning |
|---|---|
| `locked` | The host has no root in memory |
| `invalid` | The request breaks a rule in this document |
| `later` | Everything matches, but a limit is used up or the provider gave no clear answer |
| `ask` | A person has to say yes first. Use `ask`. |
| `unclear` | A web request went out and no full answer came back. It may have worked. |
| `denied` | Everything else |

**`denied` must not say which.** Otherwise a service could test which items exist. The host's own log says why.

### What the host checks

1. The connection's measurement belongs to an application in the vault.
2. All the rules in [using a permission](../features/permissions.md#using-a-permission), with the action from the table. `public` needs a valid permission for action 4 and doesn't use it up, also if that permission has field 10. If the only thing missing is a person's yes, answer `ask`. `end` and `asked` need no permission, only an application with phase 3. [`ask`](approvals.md#asking-a-person) has its own rules.
3. **Register freshness.** Use the [strict default](#register-freshness) unless the owner explicitly selected a grace period. Check before acting. A failed check must never count as a refresh.
4. For a one-use approval, the digest is `DIGEST(message)` for `sign`. For the others it is `HASH("request", CBOR [op, item ID, context, wrapped])`, with empty bytes for a field that the request doesn't have. For `call`, the context is `CBOR [method, url, headers, body]`, with `body` as bytes. Spend it in a save before answering.

**Count a use before answering,** in storage that survives a restart. Each host counts its own uses of a standing permission over the last 60 minutes. See [running multiple hosts](#running-multiple-hosts). Note each use for the [activity log](../core/objects.md#activity-box) in the same step. If one permission is used often, one entry for each hour in which it was used is enough there, and the host's own log keeps every use.

### Register freshness

**Default to no offline grace.** Before serving a protected request, the host must have verified the current register and accepted history in this unlocked session. It can reuse that verified state for less than 60 seconds. At 60 seconds, refresh before acting. If a refresh fails, deny protected requests immediately with `denied` until a successful check, subject only to the exception below. A status reply can still report lock state.

**Owner exception for standing permissions.** Only the owner can opt in, locally on the host, for up to 900 seconds. Missing, invalid or disabled settings give no grace. During a transport outage, a host may use a still-valid standing permission only while elapsed time since the last successful verification is strictly less than the selected duration. For example, a 120-second setting leaves at most 60 seconds after the first scheduled refresh fails. No additional 60 seconds are added. A service cannot request or extend grace. Retry verification on subsequent requests and enforce newly observed revocations immediately.

- Grace never bypasses permission, expiry, use-limit, application or item checks. A one-use approval always requires a committed save before acting. Grace cannot authorize a new approval, a pending question or an operation requiring a save that cannot be committed.
- A missing register, access denial, rollback, invalid history or unverifiable elapsed time invalidates cached authority. Treat only transport unavailability as an outage. A restart or new unlock requires a new successful check. Failed retries do not reset the timer.
- Tell the owner that grace can delay detection of a revocation. The timer governs new service requests. It cannot recall a value already delivered or shorten a previously issued [cache lifetime](../features/secrets.md). [Personal offline access](../features/offline.md) remains separate.

## Running multiple hosts

Use separate connection codes for each host. If a service has a limit of 100 signatures per hour on each of three hosts, it could obtain 300 in a 60-minute window. DS Vault provides no shared counter or host election. Customers can enforce stricter limits in their own deployments. No coordinator is required.

- **Shared limits.** The simplest option is to route the operation to one host with a persistent counter and give no other host that permission. For a shared budget across active hosts, enforce the customer's limit on every permitted path before acting. A gateway that sees only encrypted session traffic cannot count individual signing operations. A customer can instead check a shared budget inside each host. If that check is required and unavailable, decline the operation.
- **Permissions and approvals.** An external policy can restrict access further. Every host still checks [vault permissions](../features/permissions.md) and must commit the spend of a one-use approval before acting. A gateway decision cannot replace this save. Never retry an uncertain action on another host. The per-host counter does not grant another use of an approval. See the [limits of a register](../core/storage.md#limits-of-a-register-that-checks-nothing) when hosts see different histories.
- **Scheduled changes.** Assign one host per rotating item. Before transferring the job, ensure the old host can no longer perform it. Follow the [restart procedure](../features/secrets.md#changing-a-secret-on-a-schedule) for an existing pending value.

## Operations

- [Reading secrets, rotation and temporary logins](../features/secrets.md)
- [Signing, wrapping and decryption](../features/key-operations.md)
- [Web requests](../features/web-requests.md)
- [Asking a person](approvals.md)

## Limits

- **Whoever controls the host can approve,** because the host can save. The history shows which device did, but only afterwards.
- A temporary login works until its end, also for whoever stole it. If no host runs, the ones that a host should end stay until one does. Set an end at the provider wherever it can.
- Anyone who controls the host has the root.
- Data that a service decrypts, and a password that it gets, are as safe as that service.
- The host sees which service uses what and when. The storage doesn't, but it sees when the host saves.
- A host that stops also stops its services when `fresh` runs out. For failover, consider the [multi-host limits](#running-multiple-hosts) before granting access to a second host.

[Format index](../README.md)
