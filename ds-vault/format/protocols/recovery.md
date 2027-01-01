# 8. Recovery kits

There are two kinds, in one layout. The **root kit** restores the root. A **lock kit** restores the extra secret E of one locker with an extra lock.

For each kit, draw a fresh 32-byte pad and a random 8-byte kit ID.

```
secret       = root, or E
share 1      = pad            share 2 = secret XOR pad
payload (47) = 0x01 ‖ target ‖ share number ‖ kit ID(8) ‖ share(32) ‖ check(4)
target       = 1 for the root, 2 for an extra lock
check        = first 4 bytes of HASH("kit", the preceding 43 bytes)
```

Print each payload in Crockford base 32 without padding characters: 76 characters, in groups of five. Fill the last character's unused bits with zeros. When reading, ignore spaces and hyphens, accept lower case, and read `O` as `0` and `I` or `L` as `1`.

Join two halves only when the targets and kit IDs match and the share numbers differ. Refuse a kit of the other kind. The halves open data. They give no authority to save, which needs the recovery credential.

- **Check a root kit** by comparing the result with the root commitment before using it.
- **Check a lock kit** by opening key slots. Open the vault with the root, then try E on every key slot in the cover sheet. Exactly one must open. The printed code doesn't name the locker, so a finder learns only that it belongs to an extra lock.

### Lock kits

The root kit doesn't open a locker with an extra lock, and a lock kit opens nothing without the root. So an owner who loses every device needs both. A client must:

1. Draw E at random for each such locker. Never derive it from a password or a security key. Those protect the [unlock box](../core/unlock.md#7-opening-on-a-device) that holds E on one device.
2. Offer a lock kit when the lock is created, and check both halves **before** moving any item in. If the owner declines, say plainly that losing the password or security key means losing that locker.
3. Print it separately from the root kit. Someone who finds both whole kits can open everything. Suggest keeping at least one lock half somewhere that holds no root half.
4. Never include E in a root kit, a pairing message or anything sealed under the root alone. Another device gets E when the owner enters the lock kit there, and then stores it in its own unlock box.

A lock kit stays valid when the root changes and the key slot moves unchanged. After a device is shut out, or if someone may have seen both halves, [renew the locker](../core/history.md#exposed-lockers) and make a new kit. Older copies of the vault still open with the old one.

### Complete recovery

Every [action 7](../core/history.md#plans-and-approvals) requires a verified copy of every box needed from the current vault. This applies equally to both personal profiles, Family and Business. The recovering client checks the source **before** preparing replacement sheets or asking anyone to sign the recovery plan.

1. Start at the verified current tip and [read in order](../core/reading.md). Follow the links from the old cover, including the control box, folders, sharing box if present, all activity pages, books, items, retained trash and every file piece. Verify each box in its expected context. Even if a large file will be sealed again later, check all its pieces now. Unreferenced old boxes are outside this check.
2. For an extra lock carried forward unopened, verify the digest, size and type of the linked book and any directly linked trashed items. Preserve the slot, links and boxes and [mark the locker exposed](../core/history.md#exposed-lockers). Tell the owner its hidden contents remain unchecked until it opens. Never discard the locker. A locker being renewed needs its own secret and the full check.
3. If a copy is missing or damaged, [try the remaining stores](../core/storage.md). One verified source per box suffices. If none verifies, stop, leave the register unchanged and name what is affected locally. If any store hasn't answered, wait or retry. Only when all have answered without a good copy is a box lost. Restore a matching copy from backup and repeat the checks against the current tip.

**No one can waive this check.** Recovery cannot accept a loss, even with owner or trustee consent. A surviving writer may separately use action 5 under its usual approval rules. If that changes the tip, start recovery again. Without a writer or a matching backup, recovery stays blocked. Access to data that can still be verified is unchanged.

After the source passes, [save the new vault](../core/storage.md#register) with the required number of durable copies. Swap using the slot from the register read that supplied the checked tip. If the swap is refused, restart from the current register and repeat the source check.

### Restoring with a kit

An owner who lost every device needs both halves of the root kit, the location card and the recovery key. With recovery profile 2 they also need the independent key. Reading needs only the halves. Saving needs action 7.

1. Join the halves, read the register, and find [where to start](../core/reading.md#11-reading-in-order).
2. Check that field 10 of the newest record is the digest of the recovery key, and that field 17 names each approval key the owner still has. If not, stop. The sheets were replaced, or this isn't their vault.
3. Run the [complete recovery check](#complete-recovery). Stop on any failure.
4. Draw a new root, a new device, a new kit and a new recovery key. Draw new approval keys too, unless the old ones never left a security key. Show the new kit and keys, and have the owner check them **before** anything is saved.
5. Seal the vault again as after any [change of root](../core/history.md#changing-the-root), with every older device blocked. Keep their entries in the control box while their logs are linked. Then save it as one entry with action 7.
6. If the swap is refused, start again at step 1. Never use the old boxes with a new tip.

Tell the owner that the old sheets still open old copies of the vault. They should destroy the old sheets once the new ones are checked, and change important passwords if a device was stolen or someone may have seen the sheets.

### Looking after kits

**The owner is responsible for every kit.** No builder or provider can replace it. A client must:

1. Say before setup finishes that losing every device and the kit means losing the vault.
2. Ask the owner to enter both halves once, and check them, before calling the backup complete.
3. Recommend two separate places, and never store or upload both halves.
4. Remind the owner to test the kit once a year, and after every change of root.

A business assigns these duties to named people.

Print the [location card](../core/storage.md#location-card) with the kit. Without it the owner may hold the key and not know where the vault is.

### Recovery through trusted people

Profile 3 has two fixed presets. Each person uses a client with their own signing and KEM keys, made as for a device. Number the people from 1 in ascending trustee ID order.

| Preset | People required | Parts in total | Parts per person | Bytes per share before sealing, parts only |
|---|---|---|---|---|
| Family | 2 of 3 | 3 | 2 | 64 |
| Business | 3 of 5 | 10 | 6 | 192 |

**Splitting the root.** Use [replicated secret sharing](https://cosicdatabase.esat.kuleuven.be/backend/publications/files/conferencepaper/3124#page=3). Draw a fresh independent random 32-byte value for each part except the last. The last part is the root XOR all those values. Number the parts from 1. Give each person the concatenation of their parts in increasing part number order.

- **Family** keeps the original encoding. Withhold part n from person n.
- **Business** withholds each part from one pair of people. For parts 1 through 10 the excluded pairs in order are `12 13 14 15 23 24 25 34 35 45`. For example, person 1 receives parts 5 through 10. People 1 and 2 together lack part 1. Any third person has it.

The number of IDs fixes the preset. Require the matching digest count, payload length and owner record threshold. Refuse other combinations. Before enabling Business, check that the clients involved support it. A client that cannot check the preset must stop at the unsupported entry and keep its last accepted state. Never interpret it as Family.

**The dealing** describes one split. CBOR:

| Key | Field |
|---|---|
| 1 | Vault ID |
| 2 | Dealing ID, 32 random bytes |
| 3 | Root commitment |
| 4 | The three or five trustee IDs in ascending order. Person n is the nth. |
| 5 | The three or ten part digests in part number order, `HASH("part", dealing ID ‖ n(1 byte) ‖ part n)` |
| 6 | Waiting period in hours, 24 to 720. Suggest 72. |
| 7 | Made at |

The recovery credential in the owner record is `HASH("dealing", dealing)`.

**Messages.** `kem` and `secret` come from `ENCAP` to the receiver's KEM key.

```
share        = CBOR [statement, kem, sealed, signing key, KEM key,
                     SIGN(owner's device, "share", CBOR [statement, kem, sealed])]
  statement  = CBOR: 1 dealing, 2 person number
  sealed     = SEAL(secret, "share", kem, statement,
               CBOR: 1 owner's name, 2 parts (64 or 192), 3 location card, 4 ways to reach the owner, array of text)

receipt      = CBOR [credential, signing key, KEM key, SIGN(person, "receipt", credential)]

notice       = CBOR [statement, signing key, KEM key, SIGN(person, "notice", statement)]
  statement  = CBOR: 1 vault ID, 2 credential, 3 new device ID, 4 started at, 5 earliest release

release      = CBOR [statement, kem, sealed, signing key, KEM key,
                     SIGN(person, "release", CBOR [statement, kem, sealed])]
  statement  = CBOR: 1 dealing, 2 person number, 3 new device ID
  sealed     = SEAL(secret, "release", kem, statement, CBOR: 1 parts (64 or 192), 2 location card)
```

**Setting it up**

1. Each person records the owner's device ID and gives the owner their own ID, in person or through another channel they trust.
2. The owner's device makes the dealing and sends each person their share. Then it erases the parts.
3. Each person's client checks that the keys in the share produce the device ID it recorded, then the signature, its own number and ID, the waiting period and every digest for their parts. It stores the share like a vault secret.
4. All named trustees sign the plan for action 11. Before that, recovery through them doesn't exist.

**Recovering**

1. The owner makes keys on a new device and gives its device ID directly to the required number of people. They compare it with the keys they receive. Don't use a short comparison number.
2. **Each person makes sure that they are talking to the owner**, face to face or on a live video call. A message, email or voice alone isn't enough. Voices and faces can be faked, so ask something only the owner would know.
3. Their client sends a notice through every contact in the share, and starts the wait by its own clock. A device of the vault that receives a valid notice shows it at once, with the new device's ID. The owner can then tell the people to refuse.
4. After the full wait, and if nobody objected, the client asks the person once more and sends the release.
5. Use exactly the required number of distinct releases for this new device from one dealing. Check each trustee ID and signature and every part digest. Refuse a repeated person, a missing part or inconsistent copies. XOR each distinct part number once and check the root commitment.
6. It uses the location card to find the vault, and reads it as a [device with no history](../core/reading.md#11-reading-in-order). Check the vault ID, root commitment, dealing digest, trustee list and required count against the current owner record. Run the [complete recovery check](#complete-recovery). Stop on any failure.
7. It makes the plan for action 7, with a new root and a new dealing for the same people. The releasing trustees sign it with `plan/trustee`. Their clients sign only for the device ID they already approved.
8. It sends every trustee their new share and collects receipts.

**After any change of root** the old shares open only old copies of the vault, so make a new dealing. Get receipts before saving the change if you can. After a theft there may be no time. Then keep the share messages somewhere safe away from the device, save the change and send them afterwards. Show recovery as **not ready** until every receipt arrives.

**What it doesn't stop**

- **Enough trustees working together against the owner.** They can join their parts without waiting and without leaving a trace. With a copy of the stored boxes they can read everything outside the lockers with an extra lock. Their clients enforce the wait, not mathematics. Choose people who don't answer to each other, and tell them why.
- **Enough trustees fooled by the same request.** The wait and the notice give the owner time to object, but only if a contact still works.
- **Lockers with an extra lock.** These people can't open them. Each still needs its own [lock kit](#lock-kits).
- **People who drift away.** With the required number, the owner can name others with action 11, then change the root so the old shares open nothing new. With fewer than the required number, recovery no longer works and can't be changed. The vault still opens, but the owner has to move its contents to a new vault. Ask each person for a receipt once a year.

A person who loses their keys can't help until the owner makes a new dealing. A recovery kit can exist beside this, but it only opens the data. The authority to save comes from the required trustees.

[Format index](../README.md)
