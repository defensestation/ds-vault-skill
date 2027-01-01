# DS Vault format

This document defines the bytes a compatible client reads and writes. The only defined format is v1. Development drafts can change during [review](https://github.com/defensestation/ds-vault-contracts/blob/main/REVIEW.md). Published releases are immutable. See [releases and vault migrations](core/releases.md).

Use is covered by the [licence](../LICENSE.md).

**Who uses it.** Companies and people can build clients. Noncommercial use is free, and so is use inside a company. Selling it or hosting it for customers needs [written permission](../COMMERCIAL.md). Clients from different builders open the same vault, so an owner can leave one without losing data.

**Where it runs.** A vault needs a place for encrypted files and a place for one small value. [Section 12](core/storage.md) defines both. A folder, a Git repository, a hosted service, a peer network and a ledger can all fill at least one of those roles. None of them has to understand or enforce the rules, because every client checks them.

**Requirement words.** *Must* is a condition of compatibility or safety. *Should* allows a documented exception.

## Start here

| Building | Start with | Add when needed |
|---|---|---|
| A vault engine | [Core](core/README.md) | [Capabilities](features/README.md) and [protocols](protocols/README.md) |
| A password manager | Core, [logins](features/logins.md), [unlock](core/unlock.md) | [Codes](features/one-time-codes.md), [passkeys](features/passkeys.md), [browser helper](protocols/connect.md) |
| A secrets manager or KMS host | Core, [permissions](features/permissions.md), [service protocol](protocols/services.md) | [Secrets](features/secrets.md), [key operations](features/key-operations.md), [requests](features/web-requests.md) |
| A caller or helper | [Service](protocols/services.md) or [browser](protocols/connect.md) messages | Only the operations it uses |
| A storage provider | [Storage interface](core/storage.md), [backend mappings](backends/README.md) | [Relay](protocols/activity.md) |

The pages below form one specification. Section numbers and existing links remain available. A client may omit an operation. It must still verify the rules for the data and history it accepts. See [compatibility](#14-compatibility).

## Sections

- <a name="1-conventions"></a>[1. Conventions](core/encoding.md#1-conventions)
- <a name="cbor"></a>[CBOR](core/encoding.md#cbor)
- <a name="suite-1"></a>[Suite 1](core/encoding.md#suite-1)
- <a name="helper-functions"></a>[Helper functions](core/encoding.md#helper-functions)
- <a name="two-methods-for-every-sealed-key"></a>[Two methods for every sealed key](core/encoding.md#two-methods-for-every-sealed-key)

- <a name="2-identities"></a>[2. Identities](core/keys.md#2-identities)

- <a name="3-keys"></a>[3. Keys](core/keys.md#3-keys)

- <a name="4-boxes"></a>[4. Boxes](core/boxes.md#4-boxes)
- <a name="entry-boxes"></a>[Entry boxes](core/boxes.md#entry-boxes)

- <a name="5-contents-of-each-box"></a>[5. Contents of each box](core/objects.md#5-contents-of-each-box)
- <a name="cover-sheet"></a>[Cover sheet](core/objects.md#cover-sheet)
- <a name="book"></a>[Book](core/objects.md#book)
- <a name="item"></a>[Item](core/objects.md#item)
- <a name="cards-addresses-and-documents"></a>[Cards, addresses and documents](features/cards.md#cards-addresses-and-documents)
- <a name="one-time-codes"></a>[One-time codes](features/one-time-codes.md#one-time-codes)
- <a name="files"></a>[Files](features/files.md#files)
- <a name="passkeys"></a>[Passkeys](features/passkeys.md#passkeys)
- <a name="control-box"></a>[Control box](core/objects.md#control-box)
- <a name="using-a-permission"></a>[Using a permission](features/permissions.md#using-a-permission)
- <a name="folders"></a>[Folders](core/objects.md#folders)
- <a name="sharing-box"></a>[Sharing box](core/objects.md#sharing-box)
- <a name="activity-box"></a>[Activity box](core/objects.md#activity-box)

- <a name="6-the-vaults-history"></a>[6. The vault's history](core/history.md#6-the-vaults-history)
- <a name="head-statement"></a>[Head statement](core/history.md#head-statement)
- <a name="owner-record"></a>[Owner record](core/history.md#owner-record)
- <a name="plans-and-approvals"></a>[Plans and approvals](core/history.md#plans-and-approvals)
- <a name="adding-or-changing-recovery"></a>[Adding or changing recovery](core/history.md#adding-or-changing-recovery)
- <a name="replacing-an-approval-key"></a>[Replacing an approval key](core/history.md#replacing-an-approval-key)
- <a name="changing-administrative-roles"></a>[Changing administrative roles](core/history.md#changing-administrative-roles)
- <a name="entry"></a>[Entry](core/history.md#entry)
- <a name="changing-the-root"></a>[Changing the root](core/history.md#changing-the-root)
- <a name="exposed-lockers"></a>[Exposed lockers](core/history.md#exposed-lockers)
- <a name="keeping-entries"></a>[Keeping entries](core/history.md#keeping-entries)
- <a name="cleaning-up-boxes"></a>[Cleaning up boxes](core/history.md#cleaning-up-boxes)

- <a name="7-opening-on-a-device"></a>[7. Opening on a device](core/unlock.md#7-opening-on-a-device)

- <a name="8-recovery-kits"></a>[8. Recovery kits](protocols/recovery.md#8-recovery-kits)
- <a name="lock-kits"></a>[Lock kits](protocols/recovery.md#lock-kits)
- <a name="restoring-with-a-kit"></a>[Restoring with a kit](protocols/recovery.md#restoring-with-a-kit)
- <a name="looking-after-kits"></a>[Looking after kits](protocols/recovery.md#looking-after-kits)
- <a name="recovery-through-trusted-people"></a>[Recovery through trusted people](protocols/recovery.md#recovery-through-trusted-people)

- <a name="9-sharing"></a>[9. Sharing](protocols/sharing.md#9-sharing)
- <a name="your-sharing-identity"></a>[Your sharing identity](protocols/sharing.md#your-sharing-identity)
- <a name="adding-a-person"></a>[Adding a person](protocols/sharing.md#adding-a-person)
- <a name="letters"></a>[Letters](protocols/sharing.md#letters)
- <a name="drops"></a>[Drops](protocols/sharing.md#drops)
- <a name="delivery"></a>[Delivery](protocols/sharing.md#delivery)

- <a name="10-adding-a-device"></a>[10. Adding a device](protocols/devices.md#10-adding-a-device)
- <a name="shared-vaults"></a>[Shared vaults](protocols/devices.md#shared-vaults)
- <a name="read-only-members"></a>[Read-only members](protocols/devices.md#read-only-members)

- <a name="11-reading-in-order"></a>[11. Reading in order](core/reading.md#11-reading-in-order)

- <a name="12-backends"></a>[12. Backends](core/storage.md#12-backends)
- <a name="box-store"></a>[Box store](core/storage.md#box-store)
- <a name="register"></a>[Register](core/storage.md#register)
- <a name="working-offline"></a>[Working offline](features/offline.md#working-offline)
- <a name="several-stores"></a>[Several stores](core/storage.md#several-stores)
- <a name="places"></a>[Places](core/storage.md#places)
- <a name="what-each-backend-can-do"></a>[What each backend can do](backends/README.md#what-each-backend-can-do)
- <a name="folder-and-git-layout"></a>[Folder and Git layout](backends/folder-git.md#folder-and-git-layout)
- <a name="object-storage"></a>[Object storage](backends/object-storage.md#object-storage)
- <a name="hosted-service"></a>[Hosted service](backends/hosted.md#hosted-service)
- <a name="moving-to-another-register"></a>[Moving to another register](core/storage.md#moving-to-another-register)
- <a name="ledger"></a>[Ledger](backends/registers.md#ledger)
- <a name="witness-group"></a>[Witness group](backends/registers.md#witness-group)
- <a name="mirrors"></a>[Mirrors](backends/registers.md#mirrors)
- <a name="location-card"></a>[Location card](core/storage.md#location-card)
- <a name="limits-of-a-register-that-checks-nothing"></a>[Limits of a register that checks nothing](core/storage.md#limits-of-a-register-that-checks-nothing)

- <a name="13-hiding-activity"></a>[13. Hiding activity](protocols/activity.md#13-hiding-activity)

## 14. Compatibility

Every production implementation that handles secrets must also follow the [runtime protections and platform tests](core/runtime.md). These apply across classes, including callers that never open the vault.

| Class | Must do |
|---|---|
| **Core reader** | Sections 1–6 and 11 including structural validation of accessible items, and a box store and register from section 12. Pass the core group including all reading refusals. Can report an inventory without providing credential operations. |
| **Secrets edit** | Core reader plus ordinary save rules for editing one application secret. Pass the secrets edit group while preserving other items. This is a narrow capability. |
| **Reader** | Sections 1–6 and 11, and at least one box store and register from section 12. Pass every reading test, including all refusals. |
| **Writer** | Everything a reader does, plus saving, versions, sizes and making entries |
| **Key holder** | Everything a writer does, plus sections 7, 8 and 10, with no network access |
| **Backend** | One role in section 12. It passes the swap test and never needs the root. |
| **Host** | Everything a key holder does, plus [using a permission](features/permissions.md#using-a-permission) and [connecting a service](protocols/services.md) |
| **Sharing** | Everything a key holder does, plus section 9 with letters and drops |
| **Relay** | Section 13 |
| **Connected app or helper** | [Connecting a helper](protocols/connect.md), such as a browser extension that asks for one password |

The core and secrets groups are opt-in tests. The original Reader, Writer and Host requirements still apply to those claims. Unsupported operations must be declined. See [safe editing](core/README.md#before-writing).

Each builder publishes the class, supported operations, contract revision, selected release or draft digest, document date and test results, including skipped cases. Passing shows agreement on these cases. It doesn't show that a client is secure.

### Test files

[`format.json`](format.json) includes a mixed save that edits one application secret while preserving logins, passkeys and file links. It holds a small synthetic vault with its history, an unlock box, both kinds of recovery kit, a delivery, a pairing message, a witness certificate, three passkeys with sign-ins, a card, an address and an identity document, two files, Family and Business recoveries through trusted people, a log sealed again after a change of root, a renewed locker, a location card, one round of the activity mode, a vault with permissions for applications, changes to the list of places, and a vault with people, cards and letters, some of which must be refused. It also has members who can only read, and a [service](protocols/services.md) with a session, a signature, data keys, a scheduled change, temporary logins, web requests and an open request. The private halves of its made-up approval keys and people are there too, so that a program can be tested on making changes. It also holds altered copies and forbidden changes that a reader must refuse. The secrets in it are public and must never be used.

The file is written by a [Go program](../conformance/fixtures/generate.go) and checked by a [separate Node program](../conformance/reference/check.mjs) with its own [reader](../conformance/reference/reader.mjs), which share no code with it and call OpenSSL for ML-KEM, ML-DSA and Argon2id. Deliveries, pairings and handovers are refused with either private key missing, and a delivery is refused when it leaves X25519 out or cancels it. The passkeys cover P-256, Ed25519 and ML-DSA-65, with new passkeys, website data and a payment. RSA keys and real websites are untested. The larger file has two pieces. Bigger files are covered only by their piece counts, and sending a file with a delivery is untested. The history tests cover creating a vault, a save and all 14 actions, with refused versions of each kind except clean-up and freeze. They include a device that was away for two changes of root and a stolen device that was left off the list. They check the signed rules only. They don't test whether a named loss really had no surviving copy. The file uses fixed salts and unhedged signatures so that it can be reproduced. Real writers must use random salts.

```
cd format
go run . > format.json
node check.mjs format.json
```

## 15. Still open

1. **Independent review** of the key schedule, box layout, history rules, pairing and sharing.
2. **An outside implementation.** Both test programs were written in this project.
3. **Random values can hide a leak.** A malicious key holder could choose salts that carry key bits. Nothing here detects that.
4. **Trusted people.** Both presets need independent review and trials with real people. Losing enough trustees to fall below the threshold still requires moving to a new vault while a device can open the old one.
5. **Whole saves in the activity mode.** They are too large for a round. A smaller "changes only" message is needed first.
6. **Adapters.** A folder and a small example server pass their tests on one computer. The layouts and requests in section 12 are untested against real services.
7. **Administrative roles.** Review action 14 with separate approver devices, including key identity checks, splitting roles and stale proposals. Check whether the warnings prevent owners from accidentally disabling operations.
8. **Second algorithm set.** Suite 2 is undefined, so migration is untested at the byte level.
9. **The hybrid key.** The IETF drafts pair ML-KEM-1024 with P-384 and ML-KEM-768 with X25519. This format pairs ML-KEM-1024 with X25519, which is simple, widely available and strong against today's computers. A reviewer should confirm that choice and the derivation. Whether signatures also need a second method is undecided.
10. **Passkeys** have not been tried with a real browser, website, bank or import file. Browsers may confirm payments only with passkeys that they or the operating system hold. How the exchange format compresses `largeBlob` needs to be checked against real exports.
11. **Letters and drops.** The proofs cover the rules for both sides, but not drops or real servers. Only our own test programs have used them.
12. **Services.** The [multi-host guidance](protocols/services.md#running-multiple-hosts) describes per-host limits and a single host for each scheduled change. Failover and customer-managed coordination remain untested.
13. **Read-only members** depend on storage that offers a login without the right to write.
14. **Web requests and questions to a person** have been used only by our own test programs, with a made-up website and no real agent.
