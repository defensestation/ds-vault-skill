# Connect services: secrets, signing and encryption for programs

This is what people know from AWS Secrets Manager and KMS. A program asks for one password, one signature or one data key, and never opens the vault. Start with the [service protocol](../format/protocols/services.md), [permissions](../format/features/permissions.md) and [control box](../format/core/objects.md#control-box). Then read [secret retrieval and rotation](../format/features/secrets.md) or [key operations](../format/features/key-operations.md) for the operations you support.

There are two sides:

| Side | What it does | Test |
|---|---|---|
| **Host** | Holds the root on a computer that the owner controls. Checks every request and answers. | `scripts/test-service.mjs` |
| **Service** | Your web app, build job or agent. Holds one connection key. | `scripts/test-caller.mjs`, and `scripts/test-mcp.mjs` for [AI agents](agents.md) |

**Whoever controls the host has the root.** Run it apart from the services, on its own machine or account, with no other work on it. Say this to the person before you build it. If a service must never have a chance to reach other secrets, give it a vault of its own.

## The adapter

The tester keeps the program running. Each line is one JSON object. Bytes are base64, times are strings in seconds.

| Line | Meaning | Answer |
|---|---|---|
| `start` | State as in [features.md](features.md), with `extraSecrets`, and `code` (service code), `program` (digest of the program as measured), `folder` for the host's own data, optional `offlineGraceSeconds` (owner setting, integer 0–900, default 0), optional `fresh` (owner setting for `get`, integer 1–3,600, default 60), and `web` for [web requests](agents.md#2-the-host) | `{"ready": true}` |
| `session` | A new connection from the service | `{"ready": true}` |
| `message` | Bytes from the service | `{"message": ...}`, or `null` if the session is closed without a word |
| `now` | The new time | `{"ok": true}` |
| `sweep` | A minute has passed: end the temporary logins that are due | `{"ok": true}` |
| `rotate`: item | Do the next step of the scheduled change | `do`: see below |

Before it answers, the program may ask for storage, as often as it needs:

- `{"look": true}` gives `tip` and all `boxes`, or `{"offline": true}`
- `{"save": {"boxes": ..., "tip": ...}}` gives `{"saved": true}`, or `false` if it didn't count
- `{"provider": ...}` asks a made-up database or cloud account, for the `item` that holds its admin login. Every answer can also be `{"unclear": true}`.

| `do` | Also | Answer |
|---|---|---|
| `list` | | `names` |
| `create`, ended by the host | `name`, `password`, `role`, `end` in minutes | `{"ok": true}` |
| `create`, ended by the provider | `role`, `minutes` | `values`: `label` and `value` |
| `delete` | `name` | `{"ok": true}` |

`now` and `program` come from outside only in the test. The product uses its own clock and measures the program itself.

```sh
node scripts/test-service.mjs -- <your program>
```

[examples/service_host.mjs](../examples/service_host.mjs) shows the session, the order of the checks and the answers. The vault's own work is left out.

### Wiring the register check

Pass `register: registerAccess({refresh, offlineGraceSeconds})` to the example `handler`. Share this check across sessions for the same unlocked vault. Create a new check after locking, restarting or changing the owner setting. Without a check the example refuses protected requests.

Return `true` from `refresh()` only after checking the register, verifying history and installing the accepted state. Return `'offline'` only for transport unavailability. Return false or throw for all other failures. Use a reliable clock that includes sleep. The example uses the host clock and rejects backward jumps. Your `use(q, work, mode)` must check the permission against that state and accept only standing permissions in `'standing'` mode, including for `public`. Check again before a delayed action if the state or deadline could have changed.

Run `node scripts/test-service.mjs --group freshness -- <your program>` to test this behavior separately. The adapter's start settings simulate the owner's local choices. Never let the requesting service supply them. If both are absent, the host uses strict register checks and a 60-second cache lifetime for `get`. The focused tests need no web listener. They do not replace the full service suite.

## Build it in this order

1. **The code.** Make 20 random bytes, show them once, and put the measurement in the control box with an ordinary save. Use the program's digest too when the host can measure it, and refuse if it differs.
2. **The session.** Two messages, then numbered frames. Anything unexpected ends it without an explanation.
3. **`get`.** Return current values only. The example `handler` defaults to `fresh: 60`. An owner can select an integer from 1 to 3,600 seconds. Reject invalid configuration. This does not change the expiry of a temporary login. The same `denied` for "no permission" and "no such item".
4. **The register.** Follow [register freshness](../format/protocols/services.md#register-freshness). Refresh before the first protected request and after 60 seconds. Default to denying requests on refresh failure. Only the owner may choose a grace period for standing permissions during transport outages, measured from the last successful verification. It ends at the selected limit, at most 900 seconds. A one-use approval always needs a committed save.
5. **Limits and approvals.** Write down each use on disk before answering, so that a restart doesn't start the hour again. Spend a one-use approval in a save, wait until it counts, and only then act.
6. **`sign`, `data-key`, `decrypt`.** The key stays in the host. An approval to sign names the digest of one message.
7. **Web requests and questions**, if agents will use the host. See [agents.md](agents.md).
8. **Changing a password.**

| `do` | When | Also |
|---|---|---|
| `set` | The new value is saved. Set it at the provider. | `value` |
| `try` | After a restart: try both saved values | `pending`, `current` |
| `done` | The change is saved | |
| `wait` | No clear answer, or the save didn't count | |
| `stop` | Neither works. Tell the owner. | |

The tester calls `rotate` again with `works`: `pending` and `current` as `true` or `false`, or empty if nobody knows.

## Temporary logins

For a database or a cloud account, prefer these over a password that lasts. Read "Temporary logins" in `format/features/secrets.md`. [examples/service_host.mjs](../examples/service_host.mjs) has `makeLogin`, `roomFor` and `sweep`.

You write one small connector for each provider: list, create and delete. A host without them answers `login` with `invalid`, and the tester names it as not tested.

- **The end is in the name.** So a new host can clean up after a lost one. Don't keep a list of your own instead.
- **Pass the name, password and role as parameters.** Many databases don't allow parameters when making a user. Then quote them with the driver's own function, and check the name against the form in the format first.
- **Deleting a user often leaves its open connections and objects.** End the connections first. Give the role no right to own anything.
- Set an end at the provider too if it has one. In PostgreSQL, `VALID UNTIL` stops new logins with a password, not open connections.
- For AWS, let the host take a role for a time (`AssumeRole`). The keys end by themselves, after 15 minutes at least.
- Use an admin login that can only make users with these roles. Never the database's own superuser.
- To stop everything at once: set the most at once to 0 in the rule, and keep the rule until the provider lists none.

Try each connector against an empty test database, with the host killed at every step.

## The service's side

Use [service_client.mjs](../examples/service_client.mjs) with [service_cache.mjs](../examples/service_cache.mjs) in the same folder. Grant only the operation needed. Where possible let the host perform the action without sending a password.

For a password, prefer `await host.withValues(item, async ({Password}) => login(Password))`. The callback receives a temporary buffer. Finish using it before the promise settles. The helper clears its buffers even if the callback fails. Avoid converting them into strings. If you call `values()` directly, clear every returned buffer in a `finally` block. A low-level `ask()` reply is the caller's responsibility. Call `close()` when locking, switching accounts or retiring the client.

Closing clears active callback buffers immediately. It rejects late callback results and cancels queued requests from the old session. It cannot undo a login already sent or erase copies made by the callback. Test these races as part of the [runtime checks](../format/core/runtime.md).

The example encrypts each cache entry with its own random AES-256-GCM key, generated with export disabled through the [Web Crypto API](https://nodejs.org/api/webcrypto.html). The cache holds ciphertext and a key handle locally. It authenticates the item and expiration. No cache key travels over the wire. Expiry removes the entry even without a new lookup when the event loop can run. Every hit checks the deadline too.

JavaScript cannot reliably erase all runtime copies, including JSON strings. Keep diagnostics and crash dumps away from secrets. Review process isolation and platform memory protections for each deployment. The tests cannot establish resistance to a full process read or side channels. See [OWASP guidance on handling secrets in memory](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html#25-handling-secrets-in-memory).

```sh
node scripts/test-caller.mjs -- <your program>
```

The tester plays the host, honest and dishonest, on a local socket: 4 bytes with the length, then the message. It keeps the program running, one JSON object on each line.

| Line | Meaning | Answer |
|---|---|---|
| `start`: `socket`, `connection`, `key`, `now` | The path of the socket, the connection's ID and key (base64), the time in seconds | `{"ready": true}` |
| `now` | The new time | `{"ok": true}` |
| `get`: item, and `failed`: `true` after a login didn't work | The current values, from memory if they are still fresh | `values`: each label with its value in base64, or `refused` |
| `request` | Send this one request to the host | `answer`: the host's answer, or `refused` with the reason |

`refused` is the host's own word, or `offline` if nothing was sent, or `unclear` if it isn't known whether the host acted.

- **Never send a request again by itself.** After a lost answer, a web request, a login or an approval may already have been used. Only `get` may be tried once more.
- Use a new key and nonce for each session, and end it after an hour or after any answer that doesn't fit.
- Take the code from the platform's own secret store, or from a file that only this program can read. Never from the command line, an environment variable or the source.
- Follow [the encrypted cache rules](../format/features/secrets.md#protecting-cached-values). Measure `fresh` from the host reply. A cache hit never restarts the timer. At expiry, fetch again when needed. Skip caching if the lifetime is missing or invalid and always enforce the one-hour ceiling. Ask again when a login fails, because the password may just have changed.
- On `denied`, stop and tell a person. On `later` or `locked`, wait longer each time.
- For encryption, use one data key for a file or a batch. Store the wrapped key beside the data, and give the same `context` when opening it.

## Tell the person

- Grace is off by default. Enabling it can let a revoked service keep working during an outage until the chosen deadline.
- A service that got a password keeps it. Ending its permission stops the next request only. Change the password too.
- Data keys made earlier stay with the service that has them.
- Show limits per host. Two hosts each allowing 100 signatures an hour could allow 200 together.
- When the host stops, its services stop when `fresh` runs out.
- The host starts locked. Somebody has to unlock it after a restart, or its root sits on that machine. Let the person choose, and say what it means.

## If the customer restricts who can authorize an operation

Use the existing [shared-vault approval rules](../format/protocols/approvals.md#who-can-answer-in-a-shared-vault). A customer can add an authorization check to a trusted host or provider. Apply it to the exact operation before execution. If the customer requires this check and it fails or is unavailable, stop. A positive answer still requires the usual vault permission and any required one-use approval. A host-only rule covers only paths through that host.

If the credential itself must stay out of other members’ hands, keep it in a separate vault with restricted membership. Give the requesting service only the operation it needs. With synthetic data, check that a read-only device cannot answer, a writer can, and a valid vault approval cannot override a required external denial.

## If the customer runs several hosts

Follow [running multiple hosts](../format/protocols/services.md#running-multiple-hosts). Keep coordination in the customer’s deployment. A single host needs no additional infrastructure. Never send vault keys, secrets or signing payloads to a quota service. A customer can use an opaque budget ID and a count.

With synthetic data, check that restarting a host preserves its own limit. Where a shared limit is required, try concurrent requests on both hosts, a direct connection and loss of the customer's quota service. Check that no path exceeds the budget. Confirm that failover cannot start a second rotation or replay an uncertain operation. Report these deployment checks separately from the service suite.

## Not covered by a test

Multi-host deployment checks, the socket or TLS, how the host measures a program, real providers and your connectors, the host's time limits for a session and a web request, the limit of 20 questions an hour, and the log of uses. Web requests, questions and MCP have their own list in [agents.md](agents.md#not-covered-by-a-test). Go through them by hand and report each.
