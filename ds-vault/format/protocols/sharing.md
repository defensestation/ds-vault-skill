# 9. Sharing

There are three ways to share, and an app should offer them in plain words:

| The person wants to | Use |
|---|---|
| Give someone one password, key or note | A [letter](#letters) with a copy of the item, which can be updated later |
| Use many items together with a family or team | A [shared vault](devices.md#shared-vaults). Copy the item into it as a new item. |
| Let a program use a secret | A [permission](../features/permissions.md#using-a-permission) |

A copy can't be taken back. Whoever received a password knows it until it is changed. **Every screen that shares must say so.** A key handle (kind 3) can't be sent, because the vault doesn't hold that key.

### Your sharing identity

A person has one identity for sharing, in the [sharing box](../core/objects.md#sharing-box) of their own vault. It has a signing key and a KEM key like a device, and a **person ID** made in the same way as a device ID. All devices of that vault can use it, so any of them can send and receive. It never approves or saves anything in a vault.

**Make a new identity** after every root change that leaves a device out, and after a recovery, because that device knew the old one. The same save replaces the identity, clears the open cards and your drops, and keeps the people and shares. **Before that save, make a letter of kind 3 for each person with state 1,** signed with the old identity, and keep the parcels sealed on the device until each was sent. Afterwards nobody can sign them. Then give out new cards.

### Adding a person

1. Each person makes a **card** and sends it over any channel:

```
body = CBOR: 1 name, 2 signing key, 3 KEM key, 4 drop [type, address, drop ID, token] (opt)
card = CBOR [body, SIGN(identity, "card", body)]
```

2. Each shows a code holding CBOR `[3, person ID]`, and the other scans it in person. Over a distance, they read the whole ID to each other in a call where they recognise the voice.
3. The app checks that the card's keys produce that ID and that the signature is valid. Only then does it list the person.

**Never list or send to someone whose ID wasn't checked.** A server or a mail account that swaps the card would otherwise read everything that is sent. That a colleague's name appears in a shared vault isn't a check either, because every member can change it.

### Letters

```
statement = CBOR: 1 sender's person ID, 2 recipient's person ID, 3 vault ID, 4 number, 5 expires in seconds,
                  6 kind, 7 item ID (opt), 8 name (opt), 9 digest of the delivery (opt)
letter    = CBOR [statement, SIGN(sender, "letter", statement), delivery (empty if none)]

header (8)  = "VLTL" ‖ 0x01 ‖ 0x00 ‖ suite ‖ 0x00
secret, kem = ENCAP(recipient KEM key)
parcel      = header ‖ kem ‖ SEAL(secret, "letter", kem, header ‖ recipient's person ID, padded letter)
```

| Kind | Meaning | Fields |
|---|---|---|
| 1 | Here is an item, or a newer version of it | 7, 8 and 9 |
| 2 | I no longer share this item with you | 7 |
| 3 | My keys changed. Check me again. | None of them |

A parcel is 32,768 or 131,072 bytes, the smaller one if it fits. Whoever carries it sees neither the sender, the recipient, the item nor the kind.

**The delivery** is the one [below](#delivery), with the sender's person ID in field 2. Its vault, item, serial and expiry equal the letter's. The number is the [serial](#delivery), so it is taken in a save **before** sending. Letters of kind 2 and 3 take one as well. A letter expires after at most 30 days.

**Sending a letter.** Before the swap, keep the sealed parcel on the device together with the [tip](../core/storage.md#12-backends) that this save would make. Send it only when that tip is in the accepted history. If another entry has that number, the save never counted: throw the parcel away and make a new one. The letter's number can't tell the two apart, because the next save takes the same number. Keep the parcel until the drop has confirmed it, and send the same bytes again after a failure. This also holds after a restart.

**Reading a letter.** Check in this order and stop at the first failure:

1. The size and header. Open it with your own KEM key.
2. The recipient is you, and it hasn't expired.
3. The sender is a listed person with state 1, and the signature is theirs. Drop letters from anyone else without showing their contents.
4. The number is **higher** than the last one in field 5 for that person, vault and item. This stops repeats and an old version that arrives late.
5. For kind 1, the delivery's digest, and then the delivery itself.

**After reading it:**

- **A new item** waits until the person accepts it. Then save it as a new item in their own vault, with a new ID and new keys, and list it in field 5. If they decline, list it with state 3.
- **A newer version** of an item they accepted is applied without asking, and they are told. The old password stays as a previous value. **Ask first** if they changed or deleted the item themselves (its version isn't the one in field 8), or if the kind or a destination differs. A sender could otherwise point a saved password at another website.
- **Kind 2** ends the share. Tell the person and offer to move the item to the trash. Never delete it silently.
- **Kind 3** sets the person to state 2. Accept nothing more from them and send nothing to them until they were checked again as a new person.
- Remove the parcel from the drop only when the save counts. Remove a refused parcel at once.
- Keep an entry in field 5 for as long as a letter about it could still be valid.

**What the sender's app does:**

- Send only to a person with state 1, and never for longer than 30 days.
- List the share in field 4 in the same save that takes the number. A share is listed once for each person and item, and a newer version updates that line.
- Log the item with action 7 for kind 1 and action 10 for kind 2, with the person ID as actor. The recipient logs action 10 with their own item ID and the sender as actor.
- **Say that previous values go along.** The item is sent as it is stored. If it holds old passwords, offer to remove them in a save first.
- When a shared item's security revision rises, ask whether to send the new version, and name who has it. Send it to everyone who was chosen, in one step.
- When a share ends, send kind 2 and set state 2. Then say who still knows the password, and suggest changing it.
- Show on each item who it was sent to, and when.

### Drops

A **drop** is a place where one person can leave parcels for another. Make a new one for each card, so that one person can be blocked without the others. Without a drop, send the parcel as a file over any channel.

| Request on a [hosted service](../backends/hosted.md#hosted-service) | Login | Meaning |
|---|---|---|
| `PUT /drops/<64 hex>` | The owner's | Make a drop. The body is `HASH("drop", token)`. |
| `DELETE /drops/<64 hex>` | The owner's | Remove it and everything in it |
| `GET /drops/<64 hex>` | The owner's | The digests of the parcels in it, 48 bytes each |
| `PUT /drops/<64 hex>/<96 hex>` | The drop's token | Leave a parcel. Refuse it if the digest differs. |
| `GET` or `DELETE /drops/<64 hex>/<96 hex>` | The owner's | Fetch or remove one |

- The token is 32 random bytes. It allows leaving parcels and nothing else, not even seeing what is there. It goes in the `Authorization` header like a [login](../backends/hosted.md#hosted-service), as base64url without padding. The server stores only the digest.
- A drop belongs to the vault of the login that made it, so each of that person's devices can read it. Making it again with another digest changes the token. Answer 404 for another vault's drop.
- Answer 401 for a wrong token, also if the drop doesn't exist, so that nobody can test which drops there are. Refuse a size that isn't a parcel or a [piece of a file](../features/files.md#files). Set a limit for each drop, and answer 507 when it is full. Remove parcels after 30 days.
- **In a shared folder,** a parcel is the file `drops/<64 hex>/<96 hex>`. Whoever can write to the folder can fill it.
- **What the server learns:** that someone left a parcel in one of your drops, when, its size and the network address. It can also withhold it. It doesn't learn the names. The sender should be told when a letter wasn't fetched within a few days, and then send it again with a new number.
- **Files.** Leave the pieces in the same drop. They are sealed already.

### Delivery

This carries the item itself. It can also be sent without a letter, between two clients that checked each other's keys. In that case field 2 is the ID of the sending device.

**Statement**, CBOR: `1` vault ID, `2` sender device ID, `3` recipient fingerprint, `4` item ID, `5` item version, `6` digest of the item box, `7` serial (u64, never reused by the vault), `8` expires in seconds.

```
recipient fingerprint = HASH("recipient", recipient KEM key)
secret, kem    = ENCAP(recipient KEM key)
sealed (48)    = SEAL(secret, "delivery", kem, statement, data key)
delivery       = CBOR [statement, kem, sealed, signature, item box]
signature      = SIGN(sender, "delivery", CBOR [statement, kem, sealed])
```

The recipient must already have checked the sender's signing key and its own fingerprint through another channel. It checks the signature, fingerprint, expiry and serial **before** decapsulating. It then checks the item box digest and opens the box with the data key and the context from the statement. The recipient can keep what it receives.

**Serial.** Take the next approval number from field 9 of the [control box](../core/objects.md#control-box) and raise that field by one. Save this, with an activity entry for the item and action 7, **before** sending anything. The serial is then never used twice, even by two devices, and the log shows what was shared. The recipient keeps the pairs of vault ID and serial it has accepted until they expire, and refuses a repeat.

**Files.** The item box names the pieces, so the delivery stays small. Send the piece boxes beside it, over any channel. They are already sealed, and the recipient checks each digest. Without them the item opens and its files are missing. Files are too large for the [activity mode](activity.md#13-hiding-activity), so sending them that way would show that something was shared.

[Format index](../README.md)
