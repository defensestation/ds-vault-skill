# Features around a vault

Each part is optional. Build the client first, then add what the person wants, one part at a time. If the program doesn't have a part, its adapter answers `{"unsupported": true}` and the tester names it as not tested. A request that breaks a rule is always `{"refused": true, "why": "..."}`.

```sh
node scripts/test-features.mjs --group sharing,codes -- <your program>
node scripts/test-features.mjs -- <your program>
node scripts/test-save.mjs -- <your program>
```

**State** below means the fields of `save` in [client.md](client.md), without `changes`: `vault`, `root`, `extraSecrets`, `accepted`, `tip`, `boxes`, `device` and `now` in minutes. **A save** means `boxes` and `tip` in the answer. A person or device is `id`, `signingKey` and `kemKey`, with `signingSeed` and `kemSeed` if the program acts for it.

## More kinds of change in `save`

| `do` | Fields |
|---|---|
| `restore` | `item`, and `name` if its locker has an extra lock |
| `folder` | `name`, `parent` and `items`, with `folder` to change one that exists |
| `remove-folder` | `folder`. Refuse if it still has folders inside. |
| `add` with a value of type 3 | A [one-time code](#one-time-codes). Check the value before saving it. |
| `passkey` | `locker`, `name`, `site`, `origin`, `userHandle`, `userName`, `displayName`, `types` in the site's order, `approved`. Also answer `credential`. For website data and payments, also `credBlob`, `payments` and `verified`. |
| `passkey-data` | `item`, `value` and `approved`: replace the passkey's large website data |
| `add` with values of type 8 | A [card, address or identity document](#cards-addresses-and-documents), kinds 6 to 8. Check every field before saving. |
| `place`, `remove-place` | `id`, and for `place` also `role`, `type` and `address`. See "Places" in section 12. |
| `application` | `app`, `phase`, and `name` and `measurement` for a new one or a new build |
| `permit` | `app`, `item`, `action`, `expires` in minutes, `perHour` if limited, and `askFirst` if a person must say yes each time |
| `web-rule` | `app`, `item`, `requests`, `where` and `headers`, written as in `format/features/web-requests.md`. It replaces an older rule for the same two. Refuse an address that the item doesn't have. |
| `login-rule` | `app`, `item`, `role`, `minutes`, `most`, `endedBy`: `provider` or `host` |
| `rotation` | `item`, `label`, `every` and `next` in minutes |
| `remove-rule` | `rule`: `web`, `login` or `rotation`, with `item` and, except for `rotation`, `app` |
| `approve` | `app`, `item`, `action`, `digest`, `expires` |

Deleting an item also takes away its permissions, approvals, rules and open questions. A new build of an application does the same for its permissions, approvals and open questions.

## One-time codes

`code`: given `value` (base64) or `url` from the website's QR code, and `now` in seconds. Answer `value` and `code`.

- Show the code with the time it has left, and copy it like a password. Never show or copy the key after setup.
- Read the QR code on the device. Never send its picture anywhere.
- Say when adding one that the password and the code then sit in the same vault. Offer to keep it elsewhere for the most important accounts.

## Passkeys

`sign-in`: state, `item`, `site`, `origin`, `challenge`, `approved`, `verified`, and `prfInput` for some. Answer `credential`, `userHandle`, `clientData`, `authenticatorData`, `signature` and `prf`.

- The key holder builds what it signs. Never accept a hash or message that a page prepared.
- For a new one, save first and only then answer the website.
- On phones and computers, use the operating system's own way to offer passkeys. Try real websites by hand, with test accounts.

**Website data and payments.** The rules are in `format/features/passkeys.md`, and the requests are in `format/protocols/connect.md`. `test-save.mjs` tests what is stored, and `test-connect.mjs` tests what a website gets.

- Give website data out only as part of an approved sign-in to the passkey's own site, never with a payment.
- Say "written" only after the save. A failed write doesn't stop the sign-in.
- **A payment window shows the shop's address, the payee, the amount with its currency, and the account.** Make it look different from a sign-in, and never approve one automatically.
- Never fetch an icon or logo that a shop names.
- Browsers may confirm payments only with passkeys that they or the operating system hold. Try it by hand, and tell the person what works. Never promise that a bank accepts it.

## Cards, addresses and documents

Kinds 6, 7 and 8, with the standard fields from section 5 of the format. Another client can then show and fill them too.

- Show the last four digits in lists. Show the full number, the code on the card and the PIN only after a tap, and hide them again.
- **The PIN is never filled in or given to a helper.**
- Warn if a card number fails its check digit, and before a card or document expires.
- Identity documents are only for viewing and copying. Scans go in as [files](client.md).

## Sharing one item

This is the sealed copy itself, between two clients. For people who share, build this and then [sharing with people](#sharing-with-people).

| Request | Given | Answer |
|---|---|---|
| `share` | State, `item`, `recipientKey`, `expires` in seconds | `message`, and the save that uses up the serial and logs it |
| `receive` | As in [client.md](client.md), and `seen`: pairs of `vault` and `serial` | `itemID` and `serial`. Refuse one that was seen. |
| `send-pairing` | State, `newDevice`, `pairingSecret` | `message` for a device that was already added |

- The two people compare their full fingerprints in person or over a channel they trust, once. Without that, someone in the middle can take their place.
- Say before sending that it can't be taken back. To end access, change the password.
- `share` seals the item's own data key. Never send a locker key or a wrapping key.

## Sharing with people

This is what most people mean by sharing: pick an item, pick a person, and it arrives and stays up to date. Read section 9 of the format and "Sharing box" in section 5 first.

```sh
node scripts/test-features.mjs --group sharing,letters -- <your program>
```

| Request | Given | Answer |
|---|---|---|
| `read-card` | `card`, `code`: the bytes in the scanned code | `name` and `person` (ID). Refuse a card whose keys don't match the code. |
| `read-letter` | `parcel`, `identity` (yours, with both keys and seeds), `sharing`: the contents of an opened sharing box, `now` in **seconds**, and `current` if you have the item: `version`, `kind`, `destinations` | `decision`: `ask`, `apply`, `end` or `recheck`. For an item also `from`, `name` and `values`, each with `label` and `value` (base64). |
| `send-letter` | State, `person`, `item`, `kind`: `item` or `ended`, `expires` in seconds | `parcel`, and the save that uses up the number, lists the share and logs it |
| `take-letter` | State, `parcel`, `locker` for a new item, and `answer`: `accept` or `decline` once the person was asked | `decision`. If it's `ask`, no save. Otherwise the save. |
| `change` with `rotate` or `recover` | As in [changes.md](changes.md) | Also `parcels`: `person` and `parcel` for everyone who must hear that your keys changed |

**The screens**

1. **Add a person.** Show your code and scan theirs. Over a distance, both read the whole ID aloud on a call. Never offer "skip".
2. **Share.** On the item, choose a person or a shared vault. Say: "They keep a copy. You can't take it back." If the item holds old passwords, say that they go along and offer to remove them first.
3. **Receive.** Show who sent it and its name. The person accepts or declines. Never save before that.
4. **Update.** After a password change, ask once: "Send the new one to Ann and Ben?" An update that needs no question is still shown as news.
5. **Stop.** End the share, then suggest changing the password, because they still know it.
6. **On each item,** show who has it and since when.

**What goes wrong most often**

- Save first, then send. If sending fails, try the same parcel again. If the save was refused because another device was faster, throw the parcel away and make a new one from the new state.
- After a crash, the app must know whether that save counted. Keep the new tip next to the waiting parcel, and send only if that tip is in the history. The letter's number is no proof, because the next save takes the same one.
- Taking a letter: save first, and remove the parcel from the drop only when the save is confirmed.
- When a device is shut out, make the "my keys changed" letters **before** the save, and keep them sealed on the device until they are sent.
- An old client that doesn't know the sharing box must keep its link in the cover sheet and seal it again when the root changes. The tester checks both.

**Moving parcels.** `PUT` to the drop on that person's card, or save the parcel as a file and let the user send it. The server side is in [server.md](server.md#drops). Look for new parcels when the app opens and every few minutes while it's in use.

### Test two apps together

`test-features.mjs` checks one letter at a time. This tester runs the apps of two people with a mail server that loses answers, stops, repeats letters and swaps their order. It takes a few minutes.

```sh
node scripts/test-share.mjs -- <your program>
```

It extends the `app` request in [client.md](client.md):

| Step | What to do |
|---|---|
| `card` | Make a card for one person. `name` is yours. `drop` has `type` 3 with the `address` of a server, or `type` 1 with a folder. `login` is your own login for that server. Make the drop and answer `card` and `code`: the bytes in the scanned code. |
| `add-person` | Take a `card` and the `code` that was scanned. Refuse a card that doesn't fit. |
| `share` | Send the item `name` to `person`, or its newest version. Answer `waiting`: `true` if the letter couldn't be sent yet. |
| `end-share` | End it. Same fields. |
| `check` | Send what is waiting, then take new letters. Answer `waiting`, and `letters`: each with `from`, `name` and `decision`, and an `id` if it's `ask`. Leave out letters that are old, repeated, damaged or from strangers. |
| `answer` | `id` and `accept`: the person's answer |
| `people` | Answer `people`: each with `name`, `trusted`, and `has`: the names of the items they have from you |

An app without sharing answers these steps as unsupported. After this, try it with two people, two devices and your real server.

## Recovery through trusted people

Offer three choices. Personal uses the existing kit, location card and recovery key. Family requires any two of three trusted people. Business requires any three of five. These are recovery choices independent of the storage provider. Keep existing approval requirements in place and leave out custom threshold controls.

For [both trustee presets](../format/protocols/recovery.md#recovery-through-trusted-people), the number of people fixes the split. Require all of them to accept before activation. Show the owner how many people must be available and warn that this many people acting together could read the vault. A kit alone cannot replace trustee approvals. An extra lock still needs its own kit.

| Request | Given | Answer |
|---|---|---|
| `deal` | State, `people`, `owner` (name), `contacts`, `card`, `hours` | `dealing`, and `shares` as `person` and `message` |
| `take-share` | `message`, `person`, `sender` (ID) | `owner`, `contacts`, `receipt` |
| `notice` | The same, `newDevice` (ID), `now` in minutes | `notice` |
| `read-notice` | `notice`, `record` (current owner record) | `newDevice` |
| `release` | The same as `take-share`, `newDevice`, `asked` and `now` in minutes, `recognised`, `objected` | `release` |
| `join` | Exactly two Family or three Business `releases` for the same `device` and dealing, and the `device` | `root` |

Then use `recovery` with profile 3, and `recover`, from [changes.md](changes.md). The person's app needs its own unlock box for the share, its own clock, and a clear question before it releases anything. Walk through a whole recovery with real people and made-up data before offering it.

## Applications and AI agents

This is how a build server or an agent uses a secret without holding the vault. The **host** holds the root and belongs to the owner. The application asks it for one thing at a time.

| Request | Given | Answer |
|---|---|---|
| `use` | State, `app`, `measurement`, `item`, `action`, `recent`: minutes of the earlier uses | `{"allowed": true}` |
| `use` for one action | Also `number`, `nonce`, `digest` | `{"allowed": true}` and the save that spends the approval |
| `settle` | State, `number`, `outcome`: `confirmed`, `failed` or `unknown` | The save that records it |

- **Spend first, then act.** After a crash or a lost answer, never act again on the same approval.
- The host measures the program itself, from its files or the system's code signature. A name or token that the program sends proves nothing.
- Prefer to do the action in the host, such as signing or calling the service, over handing out the secret. What an application has read can't be taken back.
- Never let an agent approve its own request, add a permission or change a phase. Text that an agent read on a web page is not an approval.
- For web requests with a stored login, questions to a person and MCP, go on with [agents.md](agents.md).
- Show approvals in plain words: which program, which item, what it will do, and until when.

## Witnesses, mirrors and hiding activity

These protect against a storage service that lies or watches. They're described in [server.md](server.md).
