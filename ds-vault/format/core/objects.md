# 5. Contents of each box

Fields marked *opt* may be absent. Arrays marked *sorted* are in ascending byte order of their first field, with no repeats.

### Cover sheet

| Key | Field | Type |
|---|---|---|
| 1 | Sequence | u64, equal to the version in the context |
| 2 | Previous cover sheet digest | bytes 48, *opt*, absent only at sequence 1 |
| 3 | Lockers, *sorted* | array of locker entries |
| 4 | Control link | link |
| 5 | Folders link | link |
| 6 | Activity heads, *sorted* | array of `[device ID, number, digest]` |
| 7 | Saved at | time |
| 8 | [Sharing](#sharing-box) link | link, *opt* |

Locker entry: `1` locker ID, `2` name (text), `3` book link, `4` key slot (bytes 80, *opt*), `5` exposed (`true`, *opt*, only beside a key slot). See [exposed lockers](history.md#exposed-lockers).

### Book

`1` locker ID, `2` entries, *sorted*. Each entry:

| Key | Field | Type |
|---|---|---|
| 1 | Item ID | bytes 32 |
| 2 | Name | text |
| 3 | Item kind | 1 login, 2 application secret, 3 key handle, 4 note, 5 passkey, 6 card, 7 address, 8 identity document |
| 4 | Destinations | array of text |
| 5 | Item link | link |

### Item

| Key | Field | Type |
|---|---|---|
| 1 | Item ID | bytes 32, equal to the object in the context |
| 2 | Item kind | as in the book |
| 3 | Security revision | u64 |
| 4 | Destinations | array of text, equal to the book entry |
| 5 | Values | array of `[state, type, label, value]`, *opt* |
| 6 | Handle | map, *opt* |
| 7 | Changed at | time |
| 8 | Passkey | map, *opt* |
| 9 | Files, *sorted* | array of `[file ID, name, size, file key, [digests]]`, *opt*, never empty |

Exactly one of 5, 6 and 8 is present. Kind 3 uses the handle, kind 5 uses the [passkey](../features/passkeys.md#passkeys) and the other kinds use values.

- **State:** 1 pending, 2 current, 3 previous.
- **Type:** 1 password, 2 user name, 3 [one-time code](../features/one-time-codes.md#one-time-codes), 4 note, 5 opaque bytes, 6 signing key, 7 wrapping key, 8 [standard field](../features/cards.md#cards-addresses-and-documents). The label is text and the value is bytes. A signing key is a private key in PKCS #8 form with one of the [types for passkeys](../features/passkeys.md#passkeys), and a wrapping key has 32 random bytes. Both are for [services](../protocols/services.md), and only kind 2 may hold them.
- **Handle:** `1` provider ID, `2` provider's reference (bytes), `3` public key (bytes). It never contains a private key.

A website destination is the exact host in ASCII form, such as `bank.example`, with no scheme, path or port. Raise the security revision when a value, handle, file or destination changes. A change of name leaves it alone.

See [login rules](../features/logins.md) for credential use.

### Control box

| Key | Field | Contents |
|---|---|---|
| 1 | Devices, *sorted* | `1` device ID, `2` name, `3` signing key, `4` KEM key, `5` added at, `6` [person](../protocols/devices.md#shared-vaults) as `[person ID, name]` (*opt*) |
| 2 | Blocked devices, *sorted* | array of device IDs. Only for display. The list in the [owner record](history.md#owner-record) decides. |
| 3 | Applications, *sorted* | `1` app ID, `2` name, `3` measurement (bytes 48), `4` phase, `5` activation (u64) |
| 4 | Standing permissions, *sorted* | `1` permission ID, `2` app ID, `3` item ID, `4` action, `5` expires, `6` uses per hour (*opt*), `7` security revision, `8` activation, `9` epoch, `10` `true` if each use needs a yes first (*opt*) |
| 5 | One-use approvals | `1` number (u64), `2` nonce (bytes 32), `3` app ID, `4` item ID, `5` action, `6` digest (bytes 48), `7` expires, `8` security revision, `9` activation, `10` epoch |
| 6 | Receipts | `1` number, `2` app ID, `3` item ID, `4` action, `5` digest, `6` time, `7` outcome |
| 7 | Retired item IDs, *sorted* | array of IDs |
| 8 | Trash, *sorted* | `1` item ID, `2` locker ID, `3` book entry, `4` delete after |
| 9 | Next approval number | u64 |
| 10 | [Places](storage.md#places), *sorted*, *opt* | `1` ID, `2` role, `3` type, `4` address |
| 11 | [Rotations](../features/secrets.md#changing-a-secret-on-a-schedule), *sorted*, *opt* | `1` item ID, `2` label of the value, `3` minutes between changes, `4` time of the next one |
| 12 | [Temporary logins](../features/secrets.md#temporary-logins), *sorted*, *opt* | `1` item ID, `2` app ID, `3` role (text), `4` minutes (1 to 1,440), `5` most at once (u64), `6` who ends them: 1 provider, 2 host. Sorted by item ID, then app ID. |
| 13 | [Rules for web requests](../features/web-requests.md#web-requests), *sorted*, *opt* | `1` item ID, `2` app ID, `3` requests, `4` where the secret goes, `5` further header names (*opt*). Sorted by item ID, then app ID. |
| 14 | [Open requests](../protocols/approvals.md#asking-a-person), *sorted*, *opt* | `1` ask ID, `2` app ID, `3` request (bytes), `4` reason (text), `5` made at, `6` ends at |

Keep a removed device's entry in field 1 while its activity chain is still linked, so its old log can be verified. Being listed here gives no right to save. Only the owner record's writer list does.

Approvals and receipts are each in strictly ascending order of number. Every number is below field 9 and appears in at most one of the two lists. **Phase:** 1 proposed, 2 approved, 3 active, 4 suspended, 5 retired. **Action:** 1 open, 2 fill, 3 deliver, 4 sign, 5 decrypt, 6 create a data key, 7 share, 8 export, 9 pair, 10 change, 11 delete, 12 create a temporary login, 13 make a web request. **Outcome:** 1 recorded, 2 confirmed, 3 failed, 4 unknown.

Standing permissions may use actions 1 to 6, 12 and 13 only. Signing a release needs a one-use approval. Neither may name a [passkey](../features/passkeys.md#passkeys).

### Deletion and restoration

For a locker with an extra lock, trash entries would reveal item names to someone holding only the root. Put an empty name and no destinations there instead.

**Deleting an item** is one save that does all of this:

1. Remove its entry from the book.
2. Add it to the trash with the entry as it was and a time to delete it, at least 30 days ahead. Add its ID to the retired IDs.
3. Remove every standing permission, unused approval, open request, rotation and rule that names it, and take it out of its folders. Receipts stay.

Its boxes stay until that time has passed and the [clean-up rules](history.md#cleaning-up-boxes) allow it. **Restoring** puts the entry back in the book and removes the trash entry and the retired ID, but not the old permissions. An item from a locker with an extra lock needs a new name when it is restored. No new item may use a retired ID. Deleting an item doesn't take back copies, so also change a password that others may have seen.

### Folders

`1` folders, *sorted*: `1` folder ID, `2` parent ID (*opt*), `3` name, `4` item IDs, *sorted*. Refuse a missing parent or a cycle.

### Sharing box

A person's own vault keeps here who they share with. The box is optional, and an ordinary save doesn't rewrite it. A [shared vault](../protocols/devices.md#shared-vaults) doesn't need one. [Section 9](../protocols/sharing.md#9-sharing) says how it is used.

| Key | Field | Contents |
|---|---|---|
| 1 | Identity, *opt* | `1` ML-DSA seed (bytes 32), `2` KEM seed (bytes 96: ML-KEM seed, then X25519 private key), `3` made at |
| 2 | People, *sorted* | `1` person ID, `2` name, `3` signing key, `4` KEM key, `5` checked at, `6` state, `7` their drop (*opt*), `8` your drop for them (*opt*) |
| 3 | Open cards, *sorted* | `[drop ID, type, address, made at]` |
| 4 | Sent, *sorted* | `1` share ID, `2` person ID, `3` vault ID, `4` item ID, `5` last number, `6` item version sent, `7` state, `8` time |
| 5 | Received, *sorted* | `1` share ID, `2` person ID, `3` their vault ID, `4` their item ID, `5` last number, `6` state, `7` your item ID (*opt*), `8` your item version (*opt*) |
| 6 | Vaults, *sorted* | `1` vault ID, `2` name, `3` [places](storage.md#places) of that vault |

Fields 2 to 6 are always present and may be empty. A share ID is 32 random bytes.

- **State of a person:** 1 active, 2 their keys changed, 3 blocked.
- **State of a share:** 1 active, 2 ended, 3 declined. Only a received share can be declined, and only then are fields 7 and 8 missing.
- **Their drop** is `[type, address, drop ID, token]`. **Your drop** has no token, since your own login reads it.
- The same person, vault and item appear once in field 4. The same person, vault and item appear once in field 5.
- **Field 6 lists the shared vaults this person belongs to,** so that a new device can show them all. It holds no root. Each of those vaults must still [add the device](../protocols/devices.md#10-adding-a-device).

### Activity box

The body holds `1` the signed bytes, `2` the device's signature with purpose `activity`, and `3` the address of the device's previous activity box (bytes 48, *opt*, absent only at number 1). The signed bytes are CBOR:

| Key | Field | Type |
|---|---|---|
| 1 | Vault ID | bytes 32 |
| 2 | Device ID | bytes 32 |
| 3 | Number of this box | u64, equal to the version in the context |
| 4 | Previous page | bytes 48, *opt*, absent only at number 1. `HASH("log", signed bytes of the previous box)` |
| 5 | Entries | array of `[time, action, item ID, actor ID, outcome]`. Use empty bytes where none applies. |
| 6 | Entries ever recorded | u64, including this box |

The signed link names the previous page's contents, not its box. The address in field 3 isn't signed, because it changes whenever the page is sealed again. To read a log, follow the addresses back and compare each page with the signed link from the page after it. The newest page therefore fixes every older one, even when another device sealed the log again. An address may name a box that was cleaned up. The log then ends there, and a client says so.

A box has one size, so a page holds a limited number of entries. Put the entries for the save itself in first. Openings that don't fit stay on the device, sealed, and go into the next saves in order. Never drop them, and never let them stop a save.

[Format index](../README.md)
