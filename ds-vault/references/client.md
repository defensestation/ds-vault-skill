# Build a client

A client holds the key that opens the vault, so mistakes here matter most. Build the stages in order. Section 14 of the format defines each class.

| Stage | Format sections | Test |
|---|---|---|
| 1. Read a vault | 1 to 6, 11 | `--group reading` |
| 2. Open keys, kits, pairing and deliveries | 7 to 10 | `--group opening` |
| 3. Save | 4 to 6, 11, and "To save" in 12 | `test-save.mjs` |
| 4. The whole app including setup, locking, restarts, offline use, restoring and files | 5, 7, 8, 10, 11 and 12 | `test-app.mjs` |
| 5. Several devices, families and teams, and changes that need approval | 6, 8, 10 | `test-change.mjs` and `test-team.mjs`, described in [changes.md](changes.md) |
| 6. One-time codes, passkeys, folders, sharing, trusted people, applications | 5, 8, 9 | `test-features.mjs`, described in [features.md](features.md) |
| 7. Answer an extension | `format/protocols/connect.md` | `test-connect.mjs`, described in [extension.md](extension.md) |

[coverage.md](coverage.md) lists every feature with its test. If the person needs something that has none, follow the format, write your own tests that include every refusal it lists, and keep the feature off by default. Say in the report that it has no published test.

## Narrow client tests

For an inventory reader, implement `follow`, `cover` and `inventory`. For a secrets editor also implement `save` for a single `edit` operation. See the [core adapter](../conformance/reference/core-adapter.mjs) for a synthetic example. Keep all structural checks and history refusals. These groups are separate from the full client suites.

```sh
node scripts/test-client.mjs --group core -- <your program>
node scripts/test-save.mjs --group secrets -- <your program>
```

The edit updates the Current field of Orders database. Preserve the other entries, including passkeys and files. Decline changes that require unsupported validation. Claim only the [tested capabilities](../format/README.md#14-compatibility).

## Choose libraries first

List a maintained library for each of these before writing anything: SHA-384, HKDF, AES-256-GCM, Argon2id, X25519, ML-KEM-1024, and ML-DSA-87 **with a context string**. If one is missing, stop and tell the person. OpenSSL 3.5 or newer has them all.

CBOR libraries often accept more than the format allows. The reader must refuse duplicate keys, wrong key order, long forms of numbers, extra bytes and unknown keys below 64. If the library can't, write a small strict reader for the types in section 1.

## The adapter

Each request is one JSON object. Bytes are base64 and 64-bit numbers are decimal text. Answer `{"refused": true, "why": "..."}` whenever a check fails. The reason is for people and isn't scored. **A crash is not a refusal.**

| Request | Given | Answer |
|---|---|---|
| `follow` | `vault`, `root`, `accepted`, `tip`, `boxes`, and sometimes `newRoot` or `device` | `number`, `record`, `recordDigest`, `root` |
| `open` | The same, and `extraSecrets` by locker ID | Those, and `items` and `closed` |
| `inventory` | Same as `open` | Only `number`, `recordDigest`, `closed` and `items` with only `id`, numeric `kind`, decimal string `version` and `digest` |
| `cover` | `key`, `vault`, `version`, `box` | `{"ok": true}` if this cover sheet is valid by itself |
| `unlock` | `box`, `deviceSecret`, and `password` for method 1 | `secret` |
| `kit` | `target` (`root` or `lock`), `halves` | `secret` |
| `pair` | `message`, `sponsorID`, `vault`, `deviceID`, `deviceSeed`, `pairingSecret` | `root`, `tip` |
| `receive` | `message`, `senderKey`, `recipientKey`, `recipientSeed`, `now` in seconds | `itemID` |

- **`boxes`** maps a hex address to its bytes. It acts as an untrusted store.
- **`accepted`** holds the `tip` and `record` this device last accepted. Keep the corresponding verified `head` too. On an unchanged tip or a change without a new head, use that saved statement or fetch it along the digest chain. Without `accepted`, find where to start as section 11 says, and check that `root` matches.
- **`tip`** is 56 bytes. The answer's `number` is its entry number and `record` is the owner record's bytes.
- **`newRoot`** means that this device made a root change itself. **`device`** holds an `id` and a 96-byte `seed` for opening a handover.
- For `open`, **`items`** is a list of `{"name", "id", "kind", "values": [{"label", "value"}]}`. **`closed`** lists the names of lockers whose extra lock wasn't opened.

```sh
node scripts/test-client.mjs --group reading -- <your program>
node scripts/test-client.mjs -- <your program>
```

For saving, the tester sends `save` and checks the result with the project's own reader:

| Request | Given | Answer |
|---|---|---|
| `save` | The same as `open`, and `device`, `now` in minutes and `changes` | `boxes` with only the new ones, and the new `tip` |

- **`device`** holds `id`, a 32-byte ML-DSA `signingSeed`, `signingKey` and `kemKey`.
- **`changes`** is a list. `{"do": "add", "locker", "name", "kind", "destinations", "values"}` adds an item, `{"do": "edit", "item", "label", "value"}` replaces one value, `{"do": "rename", "item", "name"}` changes a name, and `{"do": "delete", "item"}` moves an item to the trash. Each value to add is `{"type", "label", "value"}`.
- More kinds of change, such as `restore`, `folder` and `passkey`, are in [features.md](features.md). For one that the program doesn't have, answer `{"unsupported": true}`. For a kind that isn't listed there or here, refuse.
- If anything is wrong, refuse and return no boxes.

```sh
node scripts/test-save.mjs -- <your program>
```

Accept nothing by default. A program that refuses everything fails, and so does one that skips a single check.

Use the item ID for identity. Two items may have the same display name, even within one locker. Keep both, display enough context to tell them apart, and require an explicit choice before reading or editing an ambiguous match.

## Build stage 1 in this order

1. The helpers in section 1. Compare them with `expected` in the test data.
2. Strict CBOR.
3. Boxes, sizes and padding.
4. Entry boxes and the chain back to the last accepted entry.
5. The rules for every action in section 6. This is the largest part. Build the record that the change **should** produce and compare every byte with the one given.
6. The cover sheet and everything it links to, in the order of section 11.

## Build stage 3 in this order

1. A strict CBOR writer. Read back everything you write with your own reader.
2. Sealed boxes with fresh salts from the system's generator. `conformance/fixtures/generate.go` uses fixed ones for its test data. **Never copy that.**
3. The item, then its book, the activity page, the cover sheet and the entry. Each one names the one before by its digest.
4. The upload: put every box, read them back, and only then swap the register. A crash before the swap must leave the old vault working.
5. A refused swap: read the new history, check it, apply the change again and build new boxes. If someone else changed the same item, show both versions. Never choose silently.
6. Fields with keys of 64 and above that you don't know: keep them exactly.

`test-team.mjs` covers a refused swap, and `test-save.mjs` covers unknown fields. No tester sees the order of uploads in step 4. Write your own test for it with a backend that fails on purpose.

## Build stage 4: the whole app

For two or three distinct implementations, use the [interoperability guide](../conformance/interop.md) after the individual app and team tests. It extends the app test adapter for one shared vault. Keep the adapter out of production.

The other testers check one answer at a time. Bugs also hide between restarts, timers and storage, so this one starts the app again and again on the same files. Connect the adapter to the product's own code, below the windows.

| Request | Given | Answer |
|---|---|---|
| `app` | `state`, `cache` and `storage` folders, `password`, `deviceSecret`, `now` in seconds, `steps` | `results`, one for each step, and `lockSeconds`, the time until the app locks by itself (15 minutes at most) |

- **`state`** is for the app's own files and **`cache`** for downloaded boxes. **`storage`** has the folder layout from section 12. Treat it as a remote service: it can change between two starts. The tester empties or damages the cache.
- **Each result** has `ok`, `state` (`none`, `locked` or `open`), `saving` (`false` if the vault isn't open or saving has stopped), `items` with the names if it's open, and `why` if it failed.

| Step | What to do |
|---|---|
| `create` | Start the setup. Also answer `vault` (the ID), `halves` and `keys`: **exactly what the screen shows the person**, not what the program knows. Each key is `{"seed"}`, or `{"publicKey"}` if it stays on a security key. Extra fields come back unchanged in `restore`, for a made-up security key. |
| `finish` | Type back what was shown and finish. `typed` is `right`, `wrong half`, `wrong key` or `missing key`, and says what the person gets wrong. |
| `unlock` | With `password` from the step if it has one |
| `lock`, `sync` | As if the person asked for it |
| `add` | `name`, `host`, `username`, `password` |
| `edit` | The item `name`, and `set` with new values for `name`, `host`, `username`, `password` and `note`, in one save |
| `show` | Show the password of `name`, `times` times. Each one goes in the activity log. Return the displayed `password` to the tester only, including a pending value if shown. |
| `lock-during` | Start the `step` inside this one and lock the vault once storage has taken its save, before the app hears the answer. Answer what the person was told about the save. |
| `stop-during` | The same, but stop the whole app at that moment, as a crash would. Do nothing more. It is the last step. |
| `restore` | On a computer without a vault, type in the old sheets: `halves` and `keys` as `create` showed them, with `vault` and `register` from the location card. Answer the **new** `vault`, `halves` and `keys` like `create`. `finish` comes next. |
| `attach`, `open-file` | Attach the file `file` with the bytes `data` to the item `name`, or answer the `data` of one. If the app has no files, answer `"unsupported": true` with `"ok": false`. |
| `wait` | Move the clock by `seconds` while the person does nothing. Run **everything** that the app does by itself, including the window's refreshes and syncs. |

```sh
node scripts/test-app.mjs -- <your program>
```

Rules that the tester checks:

1. **Show every recovery secret on screen:** both kit halves, every approval key and the recovery key. People copy by hand, so a key that only appears in print is lost. Have the person type back all of them, or a check part of each, before the vault goes into storage.
2. **Lock after a quiet time.** Only what the person does counts as activity. Mark the app's own refreshes, syncs and list updates so that they don't restart the clock.
3. **The cache is only a copy.** If a box is missing or damaged at unlocking, get it from storage and check it again.
4. **Only the history proves a rollback.** The slot isn't signed. After storage is honest again, saving must work again.
5. **A full activity page never stops a save.** Leave room for the save's own entries, and keep the other openings for later saves.
6. **A missing register is a warning.** Never make it again.
7. **Tell the truth about a save that was cut off.** Storage may have it although the app locked, stopped or lost the connection. See "An unclear result" in section 12. Note the save's log page and its openings in a file **before** the swap, and settle them at the next look. Keep the note while the save hasn't shown up, since it can still arrive late. Otherwise the person adds the item twice, and the log counts openings twice.
8. **A person can restore the vault on a new computer.** Build it before anyone relies on the app. See below.
9. **A damaged file gives out nothing,** and doesn't close the rest of the vault.

### Default unlock

Use [method 1](../format/core/unlock.md#7-opening-on-a-device) for people. Enable fingerprint or security-key verification by default where supported. The vault password opens the box together with the device secret. Have the hardware enforce verification for each use of that secret. A prompt in front of a freely readable secret gives no such protection. Keep passwordless unlock as a separate, explicit choice.

The tester supplies a simulated device secret. Check the real hardware by hand on a new installation, after a restart and offline. Cancel the fingerprint prompt or unplug the enrolled key. Even with the correct password the vault must stay locked. Verify that a successful check with the wrong password also fails, then unlock with both. Repeat after locking to catch a cached secret.

**When a new device has no supported hardware**, offer software storage once, with no preselected acceptance. For example, “This device can't protect the secret with hardware. Someone who copies your files could get the secret, leaving your vault password as the only protection. Continue on this device?” Use the same method 1 unlock box and keep the choice local. Never offer this during an unlock failure.

In the app tester, `deviceSecret: null` means the simulated hardware is unavailable. On a fresh `create`, `acceptSoftware: true` means the person accepted the warning. Otherwise they declined. Return `softwareWarning: true` only when the warning was shown. Declining returns `ok: false` without completing setup. Hardware-only clients may report `unsupported: true` on fresh setup. An already enrolled hardware device must stay locked when its key is missing.

On a disposable software installation, check file permissions, backups and exports by hand. Remove its software secret and restart. The right password alone must fail. Repeat the consent check on a new device joining or restoring a vault.

### Working offline

Use [the offline rules in section 12](../format/features/offline.md#working-offline) for interactive apps. No setup switch is needed. For example, a website might accept a new password while the home server is unreachable. Keep the password in an encrypted draft in `state`. Sync only the vault change. Never submit the password to the website again.

The tester blocks the entire `storage` folder with a file to simulate a disconnected drive. A reachable folder missing its register is a separate error.

| What happens | App adapter result |
|---|---|
| Unlock a verified local copy while disconnected | `ok: true`, `offline: true`, `saving: false` |
| Keep an add, edit or deletion on this device | `ok: false`, `pending: true`, `saving: false`. Say why the change is waiting in `why`. |
| Restart with drafts | While open, include `pending: true` until all drafts are settled. Include local additions in `items`. |
| Sync after reconnecting | Retry automatically. On success, clear `offline` and `pending`. On an item conflict, answer `ok: false`, `pending: true`, `conflict: true` and show both versions. |

Clients without offline reading or drafts report `unsupported: true` and `ok: false` on the corresponding step. Test with a real device too. Disconnect, make a change, restart, unlock and check the local status before reconnecting. Verify that locked drafts stay hidden and that an extra locker lock still applies.

Changing the device unlock password uses [section 7](../format/core/unlock.md#7-opening-on-a-device). Check it manually with storage disconnected. Restart the app and verify that only the new password works, existing drafts still open and no vault save was needed.

### Restoring

Follow "Restoring with a kit" in section 8. These are the places where it goes wrong:

- **Where to start.** The sheets hold only the newest root. After an earlier restore, entry 1 is sealed under another one. A reader that always starts at entry 1 works once and never again.
- **Check the keys against the record,** not only their spelling. Compare every key from the sheets with the digests in the newest record before showing anything new.
- **Check the [complete source](../format/protocols/recovery.md#complete-recovery) first.** Include retained trash, every file piece and all activity pages. Try alternate copies. If any required box still fails, explain what is affected locally. Return `ok: false` and `saving: false` without replacement sheets. Refuse `finish` and leave the register unchanged. A timeout calls for a retry. A confirmed loss needs a matching backup if no writer survives. Never offer to skip the box.
- **Keep unopened extra locks.** Check the visible book and trash links, retain their boxes and slots, and mark the lockers exposed. Tell the owner which contents still need their separate lock kits to check.
- **Show and check the new sheets before the swap.** Until then the old sheets must still work, and storage must be unchanged.
- **Seal everything again:** items with new data keys, files with a new ID and key, the trash, and every page of every device's log. The older devices are blocked but stay listed in the control box, so that their logs can be checked.
- **The new computer has its own device keys and unlock box.** Never copy those of the old one.
- **Print the location card** with the sheets. Without the vault ID, the register ID and the storage address, the person has keys and no vault.

An app without restoring doesn't pass. If the person wants to stop before that, say in the report and on the app's first screen that losing the computer means losing the vault.

Then check the real app by hand, because the tester sees neither the screen nor the real clock:

- Leave it open and untouched for a minute longer than its locking time. It must be locked.
- Go through setup without a printer, and compare what you copied with what the app checks.
- Restore the vault from those copies under another user account or on another computer, using only the app's screens.
- After building or moving the app, check which copy really runs. Compare it with the build, remove old builds, and see that the browser's connection names the copy that people open.
- Copy a password. It mustn't appear on the person's other devices, and it must be gone from the clipboard after a short time. On a Mac, use the pasteboard's current-host-only option.

## Rules for the finished client

- **Separate the key holder.** Keep the part that has the root in its own process or isolated module, with no network access. The part that talks to storage handles sealed boxes only.
- **Store the new tip before acting on it.** Otherwise a crash can undo rollback protection.
- **Fail closed.** On a fork, rollback or bad signature, keep the last good version, stop saving, and tell the owner in plain words.
- **Clear and lock.** Lock after a short time without the person, clear the clipboard, keep it on this device, and don't show secrets until asked.
- **Recovery before use.** Make the owner check both halves of a kit and every approval and recovery key before setup counts as finished. Say plainly that nobody can restore the vault if the sheets are lost too.
- **Browser extensions** talk to the client through `format/protocols/connect.md` and never hold the root.
- **Updates** are the biggest risk to any client. Pin dependency versions, keep them few, and tell the owner how a release can be checked.
