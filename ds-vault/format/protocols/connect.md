# Connecting a helper

Part of the [DS Vault format](../README.md). It uses the same suite, text rules and helper functions.

A **helper** is a program that needs one secret at a time, such as a browser extension. The **app** is the client that holds the root. This document defines how they talk, so a helper from one builder works with an app from another.

**A helper never gets the root, a locker key, a list of items or a passkey's private key.** It asks for one thing for one website. The app asks the person in its own window, and answers once.

## What each side trusts

- The app treats the helper as possibly dishonest. A web page may have taken it over.
- The helper is the only source for the page's address. **A dishonest helper can lie about it**, and the person may then approve a password for the wrong page. The app limits this to one login for each approval, and can't prevent it.
- Any program on the computer may carry the messages. It can block them. It can't read, change, repeat or invent one.

## Pairing

1. The app shows a code: 20 random bytes in Crockford base 32, which is 32 characters in groups of four. Reading follows the rules for [recovery kits](recovery.md#8-recovery-kits).
2. The person types or pastes it into the helper's own settings page, never into a web page.
3. Both sides derive:

```
connection ID  = first 16 bytes of HASH("connect", code)
connection key = KDF(code, "connect", connection ID, 32)
```

The code works for two minutes and for one helper. Both sides then erase it and keep the connection key. The app asks for a name, lists every connected helper, shows when each was last used, and can remove any of them at once.

## Session

Every connection starts a new session.

```
header(8)  = "VLTC" ‖ 0x01 ‖ kind ‖ suite ‖ 0x00
hello      = header(kind 1) ‖ connection ID(16) ‖ helper nonce(32)
welcome    = header(kind 2) ‖ connection ID(16) ‖ app nonce(32)
keys (64)  = KDF(connection key, "session", connection ID ‖ helper nonce ‖ app nonce, 64)
             the first 32 bytes are for messages to the app, the last 32 for messages to the helper

prefix(32) = header(kind 3 to the app, 4 to the helper) ‖ connection ID(16) ‖ u64(count)
message    = prefix ‖ SEAL(key, "frame", u64(count), prefix, padded body)
padded body = u32(length) ‖ JSON in UTF-8 ‖ zero bytes, to a multiple of 1,024
```

- Both nonces are fresh random values, so the keys are new each time and an old message can't be repeated.
- The first message each way has count 1, and each next one adds 1. **The app answers request n with message n.** The helper waits for each answer before it asks again.
- A message is at most 65,536 bytes.
- **If anything is wrong with a message**, such as its header, count, tag or padding, close the session and answer nothing. Messages after it are ignored too.

## Requests

The body is one JSON object with exactly the fields listed. Refuse a request with a missing, unknown or badly typed field. An app that doesn't have a part, such as passkeys, answers `denied` to its requests.

| `op` | Other fields | Answer |
|---|---|---|
| `status` | None | `{"ok": true, "locked": false}` |
| `fill` | `origin`, `top` | `{"ok": true, "username": "...", "password": "..."}` |
| `code` | `origin`, `top` | `{"ok": true, "code": "..."}`, a [one-time code](../features/one-time-codes.md#one-time-codes) that is valid now |
| `save` | `origin`, `top`, `username`, `password` | `{"ok": true}` |
| `passkey` | `origin`, `top`, `site`, `challenge`, `allow`, `verify`, and if wanted `credBlob`, `largeBlob` | `{"ok": true, "credential", "authenticatorData", "clientData", "signature", "userHandle"}`, and `largeBlob` if it was in the request |
| `new-passkey` | `origin`, `top`, `site`, `challenge`, `userHandle`, `userName`, `displayName`, `types`, `exclude`, `verify`, and if wanted `credBlob`, `payments` | `{"ok": true, "credential", "clientData", "attestation"}` |
| `payment` | `origin`, `top`, `site`, `challenge`, `allow`, `payeeName` or `payeeOrigin` or both, `total`, `instrument` | As for `passkey`, without `largeBlob` |
| `details` | `origin`, `top`, `kind`: `card` or `address` | `{"ok": true, "fields": {"number": "...", ...}}` |

`origin` is the page or frame that wants the login, and `top` is the page in the address bar. `challenge` and the ID values in `allow` are base64url without padding, as are the values in the answer. `challenge` has at least 16 bytes. `allow` may be empty. `verify` is `true` if the site requires the person to be verified.

**For passkeys.** Bytes are base64url without padding.

- In `passkey`, `credBlob` is `true` to read the [small website data](../features/passkeys.md#passkeys). `largeBlob` is `{"read": true}` or `{"write": "<bytes>"}`. Its answer is `{"blob": "<bytes>"}`, or `{}` if there is none, or `{"written": true}` or `false`. A write needs exactly one ID in `allow`.
- In `new-passkey`, `types` lists the names of the [key types](../features/passkeys.md#passkeys) in the site's order. `exclude` lists the credential IDs that the account already has. If the vault holds one of them for this site, tell the person and answer `denied`. `credBlob` is the data to store, and `payments` is `true`. `payments` needs `verify` to be `true`.
- In `payment`, `allow` has at least one ID. `total` is `{"currency", "value"}`. `instrument` is `{"displayName"}`, and `details` if there are any.

**For cards and addresses.** `fields` holds the item's [standard fields](../features/cards.md#cards-addresses-and-documents) by label, without `pin`. Identity documents can't be asked for. The person opens those in the app.

A refusal is `{"refused": reason}`, with one of three reasons:

| Reason | Meaning |
|---|---|
| `locked` | The app is locked. It may ask the person to unlock it. |
| `invalid` | The request breaks a rule in this document |
| `denied` | Everything else: the person said no, didn't answer within 60 seconds, or nothing matches |

**`denied` must not say which.** Otherwise a dishonest helper could test which sites a person uses. When nothing matches, the app still shows its window and waits for the person before it answers.

## What the app checks

1. **Address.** `origin` must be exactly `https://` and a lowercase ASCII host, with nothing after it. A passkey may also have a port. Refuse `http`, a path, a name before the host, capitals and an IP address.
2. **Frames.** `origin` and `top` must be equal. A login form inside another site's page is never filled. Many shops put the card form in a frame of their payment company. Those aren't filled either.
3. **Match for a password or code.** The host must equal one of the item's destinations exactly. `login.bank.example` doesn't match `bank.example`.
4. **Match for a passkey.** Follow the [signing rules](../features/passkeys.md#passkeys). The app builds the signed data itself, and `site` must be the stored site. For a new passkey, `site` follows the same rules for the address and is then stored. A payment may come from another site, and only a passkey that may confirm payments matches.
5. **Approval.** Ask every time, in the app's own window, never in a web page or the helper. Show the full address from the request and the item's name. If several items match, the person picks one. For a payment, also show the payee, the amount and the account. For a card or an address, any website may ask, so the address is all the person has to judge by. If the item has destinations, one must equal the host.
6. **One answer.** Send only the item that the person picked, and only for the request they saw. Nothing is sent early or kept for later.
7. **Record it.** Add the opening to the [activity log](../core/objects.md#activity-box). A `save`, a new passkey and a write of website data become vault changes like any other. **Answer only once the change is saved.** If it can't be saved, `save` and `new-passkey` are `denied`, and a write is `{"written": false}`.

The app never offers a request that lists items, searches, exports or changes settings.

## What the helper must do

1. **Take the address from the browser**, never from the page or a script inside it.
2. **Ask only after the person clicks** the helper's own button, menu or shortcut. A page can't start a request.
3. **Check again before filling** that the same document is still showing. Fill only that frame, and only visible fields.
4. **Keep nothing.** Never store, log or send the login anywhere else. Drop it after filling.
5. **Keep the connection key away from page scripts.** Anyone who copies it can ask the app for logins, but still needs the person's approval each time.

## Limits

- A script on the genuine site, or another extension that can read the page, can read a password after it is filled. Passkeys avoid this.
- Malware that controls the computer can defeat both sides.
- **A shop's page can see a card after it is filled,** like any card that is typed in. Confirming a payment with a passkey avoids this.
- **Payments depend on the browser.** A browser may handle these requests itself and never ask an extension.
- Filling other apps isn't defined yet.

[Format index](../README.md)
