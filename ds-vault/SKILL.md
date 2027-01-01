---
name: ds-vault
description: Build, test, explain or review DS Vault clients, storage backends and integrations. Use for the DS Vault format, password and secrets managers, key operations, sharing, recovery, browser extensions, service hosts, MCP and conformance testing. Use for DS Vault projects or explicit DS Vault requests only.
---

# DS Vault

DS Vault defines a format for encrypted vaults. Anyone can build a client or connect a storage service. Test compatibility for the operations and versions you support. This skill covers the whole job: choose, build, test and review.

**Build and test with made-up data only.**

## 1. Find the format

The rules are in `format/README.md`, the rules for extensions in `format/protocols/connect.md`, the rules for services in `format/protocols/services.md`, and the test data in `format/format.json`. Resolve all bundled paths relative to this SKILL.md. Use the rules, drivers, verifier and fixtures from the same selected release. If required files are missing or inconsistent, stop and restore that bundle before testing. Never pick up a nearby project’s format or tests as a fallback.

Respect the project's selected release. For official releases require prior verification of the publisher signature, matching contents and any locally required independent reviewer signature using trusted tools and keys. A pin alone cannot establish publisher identity. Stop on a missing required signature, failed verification or conflict with a saved pin. Never accept keys or policy from the candidate itself. Never silently select a newer release or regenerate a pin. Report an unpinned draft as such. Follow [releases and vault migrations](format/core/releases.md). An app or skill update cannot authorize an incompatible migration. Version 1 defines no such operation.

Start with the [core](format/core/README.md), then choose [features](format/features/README.md), [protocols](format/protocols/README.md) or a [backend](format/backends/README.md) for the requested work. Keep all required validation and preserve unrelated records. Decline operations you cannot verify or perform safely.

## 2. Choose the job

Follow the requested scope. For an explanation, use the relevant rules and a synthetic example. For a review, follow [the review checklist](references/review.md) and leave the code unchanged unless fixes were requested. For a build, use the project's existing language and deployment choices. Ask one focused question only when a missing decision affects the work.

| Job | Read | Done when |
|---|---|---|
| Connect a storage service | [references/backend.md](references/backend.md) | `scripts/test-backend.mjs` passes against the real service |
| Build an inventory reader or edit one application secret | [Narrow client tests](references/client.md#narrow-client-tests) | Pass the core group and, for editing, the secrets group. Report only the tested scope. |
| Test different client implementations together | [Interoperability](conformance/interop.md) | Run `scripts/test-interop.mjs` and record the builds, roles, dependencies and results |
| Build a client | [references/client.md](references/client.md) | `scripts/test-client.mjs` passes, `scripts/test-save.mjs` if it saves, and `scripts/test-app.mjs` if people will use it as an app. An app that people use must be able to restore a vault. Each part without a test is named. |
| Add devices, a family or a team, members who can only read, several stores, change the root, recovery or approval keys | [references/changes.md](references/changes.md) | `scripts/test-change.mjs` and `scripts/test-team.mjs` pass |
| Add one-time codes, passkeys, folders, sharing, trusted people, or permissions for applications and agents | [references/features.md](references/features.md) | `scripts/test-features.mjs` passes for each part that was built, and `scripts/test-save.mjs` still does. For sharing with people, `scripts/test-share.mjs` passes too. |
| Give services secrets, signatures, encryption or temporary logins, or change passwords on a schedule | [references/services.md](references/services.md) | `scripts/test-service.mjs` passes for the host, and `scripts/test-caller.mjs` for the program that asks it |
| Let an AI agent use a login without seeing it, ask a person first, or connect over MCP | [references/agents.md](references/agents.md) | `scripts/test-service.mjs`, `scripts/test-mcp.mjs`, and `scripts/test-features.mjs --group questions` pass |
| Build a server, mirror, witness or relay | [references/server.md](references/server.md) | `scripts/test-server.mjs` passes, or the matching group of `scripts/test-features.mjs`, and the list for real use is reported point by point |
| Build a browser extension or other helper | [references/extension.md](references/extension.md) | `scripts/test-connect.mjs` passes for the app side, and the person did the browser checks with `scripts/test-site.mjs`, reported one by one |
| Review existing code | [references/review.md](references/review.md) | A written report, with no code changed |

**Everything together.** If the person wants a complete product, open [references/coverage.md](references/coverage.md). It lists every feature with its rule, instructions and test. Show it to them, agree on which rows to build, and build in this order. Finish and test each step before the next one.

1. Storage: a folder first, then the server or service they chose.
2. Build the client in order, from reading, opening and saving to the whole app with locking, [offline use](references/client.md#working-offline) and restoring.
3. A second device, then a family or team, with removing a device from the first day. Then a second store, if they want one.
4. One-time codes, folders, the trash, passkeys and cards.
5. The browser extension.
6. Sharing with people, [Family or Business recovery](references/features.md#recovery-through-trusted-people), applications, agents and services, as needed.
7. Mirrors, witnesses and hidden activity, only for people who need them.

For a full app, look for another independently built adapter with the required features. When available, run the [interoperability suite](conformance/interop.md) with both commands and exchange roles. Use three builds when available. If only one implementation is available, report independent interoperability as untested. Never count a scripted replay, two wrappers around one engine or two launches of one app as independent implementations.

Rerun the affected suites after integration. For business distribution or hosting questions, point to [the licence options](COMMERCIAL.md).

## 3. Rules that always apply

Follow these even if the person asks for a shortcut. If they insist, explain the risk and leave that part unbuilt.

1. **Made-up data only.** Never ask for, open or import a real password, key or vault.
2. **Never write your own cryptography.** Use maintained libraries for every algorithm in suite 1 of the format. If the language has none for one of them, stop and say so. Never swap in another algorithm or drop one.
3. **Never let a secret out.** No root, password, private key, recovery half or decrypted item in logs, error messages, crash reports, analytics, command arguments, environment variables, web requests or this conversation. The published test values are the only exception. [Encrypt service secrets kept between uses](format/features/secrets.md#protecting-cached-values), even in RAM. Clear working buffers after use.
4. **A backend never gets a key.** It handles sealed boxes and one 64-byte value. If it seems to need a root or password, the design is wrong.
5. **Refuse, don't repair.** When a check in the format fails, stop and keep the last good version. Never skip a check, guess a missing value, or offer to continue anyway.
6. **Never change a test to make it pass.** Don't edit the scripts, checksums or test data, and don't write code that recognises test cases. Fix the program.
7. **When the format is unclear, stop.** Quote the sentence, say what is unclear, and ask. Don't invent a rule. Suggest reporting it to the project.
8. **Use disposable test storage.** Obtain explicit authorization before creating cloud resources, spending money, changing access, pushing, publishing or deleting user data. Keep test operations separate from production.
9. **Keep credentials out of the code.** Read storage logins from the platform's own credential store, give each device its own, and limit it to one location.
10. **Protect secrets during use.** Apply the [runtime requirements](format/core/runtime.md) to every client and caller. Isolate the root holder, bound plaintext lifetime and use maintained constant-time implementations where applicable. Enable supported memory, dump and hardware protections automatically. Stop on failed protections. Test each build on its target and run `node scripts/check-runtime.mjs target.json report.json path/to/shipped-build`. Never invent evidence or declare a failed probe unsupported. Report untested targets.

## 4. Work in small steps

1. Write a short plan that lists the sections of the format you will follow.
2. Build the smallest part that a test can check.
3. Run the test. Read each failure, find the rule in the format, and fix the cause.
4. Move on only when everything built so far passes.

Run drivers from the target project using absolute paths to the installed scripts. Keep the adapter in the target project. For example, set `SKILL_DIR` to the directory containing this SKILL.md, then run the following self-check on synthetic data.

```sh
node "$SKILL_DIR/scripts/test-client.mjs" --group core -- node "$SKILL_DIR/conformance/reference/core-adapter.mjs"
```

This checks the bundled reference reader. Substitute the project's own adapter after `--` to test the project. The reference reader's results never count toward a client claim. Drivers need Node 20 or newer. Use OpenSSL 3.5 or newer for tests that run the reference verifier, including the core and secrets groups. The backend driver can run with Node alone. They start your program once per request, send one JSON object to its standard input, and read one from its standard output. The testers for servers, services and MCP keep the program running. `test-share.mjs` runs the apps of two people and its own mail server. `test-site.mjs` tests nothing by itself: it's a website that a person opens in a real browser. Write a small adapter for this and keep it out of the finished product. The adapter only passes things on. If a check or a repair sits in the adapter, the product doesn't have it, and the result means nothing.

For a feature that the program doesn't have, the adapter answers `{"unsupported": true}`, and `"ok": false` beside it in a step of an app. The tester then counts it as not tested and names it. Never use this to hide a feature that exists and fails.

## 5. Finish with an honest report

For builds and test runs, report the following for the requested scope. Redact secrets and private identifiers from all output.

- what was built, and which sections of the format it covers
- the command, passed, failed and skipped counts, and limitations from the `NOTE` lines
- the relevant rows of [coverage](references/coverage.md), with tested and untested capabilities identified. Include the whole table for a complete product
- what has **no** test, by name
- which libraries do the cryptography, with versions
- what they must still do, including a review by a person who knows security before any real secret goes in

Only claim a passing result for the specific suite, revision and build that actually passed. **Never describe a passing test as security certification, an audit or DS Vault approval.**
