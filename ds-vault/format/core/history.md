# 6. The vault's history

The current state of a vault is its **owner record**. Every change adds one **entry** to a chain, and the newest entry holds the current record. Each entry names the one before it and carries the signatures that allow the change, so any client with the root can check it alone.

### Head statement

CBOR, signed by the saving device with purpose `head`: `1` vault ID, `2` sequence, `3` cover sheet digest, `4` previous cover digest (*opt*, absent only at sequence 1), `5` epoch before the change, `6` device ID, `7` digest of the owner record this change replaces (*opt*, absent only in the first entry).

### Owner record

| Key | Field | Type |
|---|---|---|
| 1 | Owner ID | bytes 32 |
| 2 | Vault ID | bytes 32 |
| 3 | Sequence | u64 |
| 4 | Cover sheet digest | bytes 48 |
| 5 | Register ID | bytes 32 |
| 6 | Epoch | u64 |
| 7 | Recovery serial | u64 |
| 8 | Recovery profile | `[0]` none, `[1]` personal, `[2]` personal with approval, `[3, [three trustees], 2]` or `[3, [five trustees], 3]` for [trusted people](../protocols/recovery.md#recovery-through-trusted-people) |
| 9 | Root commitment | bytes 48 |
| 10 | Recovery credential | bytes 48, a key digest or share descriptor digest for active recovery. Profile 0 starts with `zero(48)` at creation. See the replacement rule below. |
| 11 | Retired commitments, credentials and approval keys, *sorted* | array of bytes 48 |
| 12 | Writers, *sorted* | array of device IDs |
| 13 | Blocked devices, *sorted* | array of device IDs |
| 14 | Storage | `[copies needed, [provider IDs]]`, stores in the owner's order of preference. A **provider ID** is 32 random bytes that stand for one store. See [several stores](storage.md#several-stores). |
| 15 | Frozen | `true` or `false` |
| 16 | Inventory version | u64 |
| 17 | Approvers | array of `[role, key digest]`, in ascending order of role. Roles are 1 to 9, none appears twice, and role 1 is always present. |
| 18 | [Readers](../protocols/devices.md#read-only-members), *sorted* | array of device IDs, *opt*, never empty |

The record digest is `HASH("record", encoded record)`. A trustee is a trusted person who can help with recovery. Each is listed as `[trustee ID, key digest]`, sorted by ID. The ID is made from that person's two public keys in the same way as a device ID, and the key digest is that of their signing key. **No key digest of a trustee may be in field 17.** Check this whenever either field changes, so nobody holds both kinds of power. The model's *pointer* is the register here.

### Plans and approvals

An ordinary save needs only a signed head statement from a live writer. A **live writer** is listed in field 12, isn't in field 13, and the record isn't frozen. Every other change needs a **plan**, CBOR:

| Key | Field |
|---|---|
| 1 | Digest of the exact current record |
| 2 | Action |
| 3 | Parameters |
| 4 | Register ID after the change |
| 5 | Storage after the change |
| 6 | Cover sheet digest after the change |
| 7 | Expires, in seconds |

An approval is `[purpose, signing public key, KEM key, signature]` over the plan bytes. The KEM key is empty unless a device signs, when both keys are needed to recompute its ID. **The purpose names the role**, so an approval for one thing can't serve as another.

| Purpose | Key that must sign |
|---|---|
| `plan/owner` | Approver role 1 |
| `plan/membership` | Approver role 2 |
| `plan/relocation` | Approver role 3 |
| `plan/fewer-copies` | Approver role 4 |
| `plan/loss` | Approver role 5 |
| `plan/independent` | Approver role 6 |
| `plan/resolution` | Approver role 7 |
| `plan/handoff` | Approver role 8, the old register's operator |
| `plan/fence` | Approver role 9, who can shut the old register |
| `plan/recovery` | The recovery credential in field 10 |
| `plan/other-approver` | A key in approver role 2 or 6, other than the owner's key and the key being replaced |
| `plan/new-approver` | The replacement key for action 12 or each key gaining a role for action 14 |
| `plan/new-recovery` | The key whose digest becomes field 10, to prove that someone holds it |
| `plan/trustee` | Exactly the required number of distinct trustees in the current field 8 sign. |
| `plan/new-trustee` | A trustee in the new profile, to prove that they accepted and checked their share. Every new trustee signs. |
| `plan/cosigner` | A live writer other than the device named in the plan |
| `plan/writer` | A live writer |
| `plan/joining` | The device being added, or the one whose rights change |

One key may hold several roles. **The membership, relocation, loss and independent keys must not be kept on a device that saves**, or a stolen device could approve its own requests. A person can keep them on one security key.

| Action | Parameters | Needs | Signs the head |
|---|---|---|---|
| 1 Move the register | `[]` | Owner, and handoff or fence | Nobody. The head stays. |
| 2 Change storage | `[]` | Owner, relocation | Nobody |
| 3 Enroll | `[sponsor ID, device ID]` | Owner, membership, joining | Sponsor |
| 4 Remove | `[sponsor ID, device ID]` | Owner, membership | Sponsor |
| 5 Accept loss | `[[lost digests], [replaced digests]]`, sorted | Owner, loss | Any live writer |
| 6 Reconcile | `[]` | Owner, resolution, fence | Nobody |
| 7 Recover | `[device ID, root commitment, recovery credential, approvers]` | Recovery authority for the profile | The new device |
| 8 Rotate the root | `[device ID, root commitment, recovery credential, [kept writers]]`, and `[kept readers]` if there are any | Owner, and either cosigner or the recovery authority | The named device |
| 9 Clean up | `[]` | Writer | Nobody |
| 10 Freeze | `[]` | Writer, and roles 7 and 9 must exist | Nobody |
| 11 Change recovery | `[device ID, recovery profile, recovery credential]` | See [below](#adding-or-changing-recovery) | Nobody. The head stays. |
| 12 Replace an approval key | `[device ID, old key digest, new key digest]` | See [below](#replacing-an-approval-key) | Nobody. The head stays. |
| 13 Add a reader | `[sponsor ID, device ID]` | Owner, membership, joining | Sponsor |
| 14 ChangeRoles | `[writer ID, complete proposed approver list]` | [Current authorities and recipients](#changing-administrative-roles) | Nobody. The head stays. |

- **Recovery authority:** profile 1 needs `plan/recovery`. Profile 2 also needs `plan/independent`. Profile 3 needs `plan/trustee` from exactly two distinct Family trustees or three distinct Business trustees. Refuse one whose signing key is also in field 17. A trustee signs with their KEM key, as a device does.
- **Recovery cannot accept loss.** Before preparing action 7, the recovering client must [verify the complete source](../protocols/recovery.md#complete-recovery) against the current tip. No signature can replace that check. Action 5 remains separate.
- **Fewer copies.** Lowering the copy count also needs `plan/fewer-copies`.
- **Recovery that changes storage or the register** also needs relocation, and handoff or fence when the register changes.
- **A frozen vault** accepts only reconcile and recover, each with resolution and fence. Reconcile requires a frozen vault.
- **Never freeze without a way out.** Refuse action 10 unless field 17 has a key for role 7 and one for role 9. Any live writer can freeze, so without this rule a stolen phone could lock the vault for good. At setup, a client should ask the owner for both keys and keep them off the devices that save. If one is lost, [replace it](#replacing-an-approval-key) at once, because that can't be done while the vault is frozen.
- **Without those two keys,** the owner responds to something suspicious by removing the device or changing the root.
- **Removing a device doesn't take the root away from it.** It can no longer save, but if it kept the root it can still open anything it obtains from storage, including later versions. If the device was stolen or isn't trusted, [rotate the root](#changing-the-root) instead and leave it off the list. That removes it and changes the root in one step. Change any passwords it could open.
- **Enroll, remove and add a reader:** the sponsor is a live writer other than the target, and the target was never blocked. Enrolling a reader makes it a writer, and adding a writer as a reader takes away its right to save. A device is never in fields 12 and 18 at once. A trustee can't become a device of the vault, here or through action 7.
- **No recovery (profile 0).** Refuse action 7. When action 8 keeps profile 0 or action 11 switches to profile 0, use a fresh 48-byte placeholder that matches no key, current commitment, credential or retired value. It grants no recovery authority. When enabling recovery from profile 0, use the credential for the new profile instead.
- **Accept loss:** both lists are sorted, and the first isn't empty.
- **Recover and rotate:** the new commitment and credential differ from each other and from every current or retired one. The recovering device is new to the vault. It cannot already be a writer, reader or blocked device. The new approvers follow the rules for field 17, so a recovery always leaves an owner key. The rotating device is a live writer.
- **Rotate:** each kept list is sorted and has no repeats. The first includes the rotating device, and every device on it is a live writer. Every device on the second is a reader now. All others are blocked. A recovery blocks every reader too. See [changing the root](#changing-the-root).

#### Adding or changing recovery

Recovery can replace every device, so it's the first thing a thief would try to add. Action 11 always needs all of these:

1. `plan/owner`.
2. `plan/writer` from the live writer named in the plan.
3. Proof that the new recovery works. Profiles 1 and 2 need `plan/new-recovery` from the new recovery key. Profile 3 needs `plan/new-trustee` from everyone named in the new preset, including anyone retained from the old one. Profile 0 needs none.

It also needs **one** more, depending on the current profile:

| Current profile | Also needed |
|---|---|
| 0, none | `plan/independent` from a **different key** than the one that signed `plan/owner`, **or** `plan/cosigner` from a second live writer |
| 1, 2 or 3 | The current recovery authority, with every part it requires |

The new credential must differ from the root commitment, the current credential and every retired value. Refuse a change from profile 0 to 0 and a frozen vault. For profile 3, accept only 2 of 3 or 3 of 5. Refuse duplicate IDs or signing key digests, unsorted IDs, an ID that is a writer, reader or blocked device, a key digest that is retired, and a trustee whose signing key is in field 17.

A new vault starts with profile 0, 1 or 2. Name trusted people afterwards with action 11. When switching presets the old threshold authorizes the change and every new trustee accepts their new share.

- **What this stops.** A stolen device can't add recovery, even together with the owner key. An owner key can't replace a recovery key that already exists.
- **What it doesn't stop.** Someone who holds the owner key, a separate approval key and an unlocked device can do it. So can someone with the owner key and two devices, who could already rotate the root.
- **A lost recovery key** can't approve its own replacement. Rotate the root instead, with the owner key and two live devices. The other devices can stay.
- **Tell the owner on every device** when recovery changes, and ask whether they expected it. If they didn't, freeze the vault at once, or change the root if it can't be frozen.
- **At setup,** if the owner declines recovery, a client must say what they would need to add it later. It should create the independent approval key as a separate key. With one key for both roles and only one device, recovery can't be added.
- **The old recovery material still opens the vault.** Action 11 keeps the root. Anyone who has the old kit, or enough trustees under the old preset, can still read everything that the root opens. When the current profile isn't 0, a client must say so, [change the root](#changing-the-root) as the next step, and show the replacement as **not finished** until the root commitment changes. Changing the root still can't take back copies that were already opened.
- A new recovery key opens nothing by itself. Make and check a [recovery kit](../protocols/recovery.md#8-recovery-kits) for the root at the same time.

#### Replacing an approval key

Action 12 replaces one lost or exposed approval key without a recovery. It always needs all of these:

1. `plan/writer` from the live writer named in the plan.
2. `plan/new-approver` from the new key.
3. The approvals in this table.

| Lost key | Also needed |
|---|---|
| Any key that doesn't hold role 1 | `plan/owner`, and **either** `plan/other-approver` **or** the current recovery authority |
| The owner's key (role 1) | The current recovery authority **and** `plan/other-approver` |

- The old digest must be in field 17. The new key takes **every** role the old one held, and no others.
- The new digest must not be in field 17, equal the root commitment or the recovery credential, belong to a trustee, or be retired. The old digest is retired, so a lost key that turns up later can never be approved again.
- Refuse any approval signed by the old key, whichever role it signs for. With recovery profile 2, a lost independent key therefore can't take part in the recovery authority. Use `plan/other-approver` from the membership key.
- When the recovery authority is used, the recovery key must not also be in field 17. One key can't count twice.
- Refuse a frozen vault. Head, root, writers, storage, register and recovery stay the same. The epoch rises, so approvals that weren't used yet are dead.

Only roles 2 and 6 can vouch for a new key. A key trusted with one small job, or the old register's operator, could otherwise help to take over the stronger roles.

- **What this stops.** The owner key and a device can't replace another key. A stolen owner key can't be used to replace itself.
- **What it doesn't stop.** Someone who holds the owner key, a membership or independent key and an unlocked device can replace the rest. If they hold the membership key they can already add their own devices.
- **When it can't help.** If one key holds every role, or the owner key is lost and the vault has no recovery, no second key can vouch. Say so at setup and recommend at least two approval keys and a recovery kit. With recovery set up, a full recovery still works.
- **Tell the owner on every device** when an approval key changes, as for a change of recovery.

#### Changing administrative roles

Action 14 adds, removes, transfers or splits assignments for roles 2 through 9. For example, the owner can give IT the membership role while leaving storage changes with the previous key. IT can then co-approve device enrollment with the owner. IT receives the plan to sign and never needs the root, an unlock box, a device membership or a copy of the vault.

1. Propose the entire new field 17 in role order with no repeats. Require a change. Keep role 1 and its current digest. Use action 12 to replace a lost owner key or action 7 for recovery. Reject retired digests, the root commitment, the recovery credential and trustee signing key digests.
2. Require `plan/writer` from the named live writer and `plan/owner` from the current owner. Also require **one** of the following from the current record. Use `plan/other-approver` from a membership or independent key distinct from the owner, or use the full recovery authority for the current profile. In the latter case refuse a recovery credential that is also an approver key.
3. Compare exact role and digest pairs. Every key gaining at least one role signs the same plan once with `plan/new-approver`, including a key that already holds another role. Its KEM field is empty. Reject missing or extra acceptances. No key gaining a role may sign in any other capacity on this plan.
4. With recovery off, keep a membership or independent key separate from the owner. Profile 2 must keep an independent key separate from the owner. Warn which operations would become unavailable before signing. In particular, freezing requires both resolution and fence.
5. Retire each key losing its last role exactly once. Keep every previous retirement. Increment the epoch. Write just the signed history entry. Keep the root, cover sheet, device lists, register ID, storage and recovery unchanged. Refuse when frozen. If the current record changes, start again with fresh signatures.

Show the previous and proposed assignments with verified key identities before signing. Tell the owner on every device once the change is accepted. Removing a role stops future approvals in that role. It does not revoke separate device access. Upgrade clients that check history before the first use. A client unable to verify action 14 must stop at that entry.

**The new record** equals the old one except for the fields below.

| Change | Fields that change |
|---|---|
| Save | Sequence + 1, cover digest |
| Clean up | Inventory version + 1 |
| Freeze | Frozen is `true` |
| Actions 1 to 8 and 11 to 14 | Epoch + 1, frozen is `false`, register and storage from the plan |
| Actions 3, 4, 5, 7, 8, 13 | Also sequence + 1 and the plan's cover digest |
| Enroll, add a reader | Device added to field 12 or 18, and taken out of the other one |
| Remove | Device taken out of field 12 or 18, and blocked |
| Recover, rotate | Also recovery serial + 1, new commitment and credential, and the old two retired |
| Recover | Also the named device as the only writer, no field 18, and all other writers and readers blocked |
| Rotate | Also the kept writers in field 12, the kept readers in field 18, and all others blocked |
| Change recovery | Also recovery serial + 1, the new profile and credential, and the old credential retired |
| Replace an approval key | Also the new digest in place of the old one in field 17, and the old one retired |
| Recover | Also the approvers from the plan, none of them retired |
| ChangeRoles | Also field 17 from the plan and the new retirements in field 11 |

### Entry

| Key | Field | Type |
|---|---|---|
| 1 | Owner record after the change | bytes |
| 2 | Handovers, *sorted* by device ID | array, *opt*, present only when a rotation keeps other devices |
| 3 | Head statement | bytes, *opt* |
| 4 | Head signature | bytes 4,627, *opt* |
| 5 | Signer's signing key | bytes 2,592, *opt* |
| 6 | Signer's KEM key | bytes 1,600, *opt* |
| 7 | Plan | bytes, *opt* |
| 8 | Approvals, in ascending order of purpose and then signing key | array, *opt* |

Fields 3 to 6 appear together, and so do 7 and 8. A save has the first group. A change with a new head has both. Every other change has only the second. Entry 1 creates the vault and has only the first group.

**Creating a vault.** The first device draws the vault ID and root, then writes entry 1. Its record has sequence 1, epoch 1, recovery serial 0, inventory version 1, the device as the only writer, frozen `false`, and nothing retired or blocked. The owner's approval keys and recovery credential must exist first. If the owner declines recovery, the profile is 0 and the credential is `zero(48)`. The head statement has sequence 1 and epoch 0, and leaves out fields 4 and 7. Approver role 1 must be present.

A reader that starts at entry 1 checks all of this, the signature, and the root against the commitment. Nothing in entry 1 proves that the vault is genuine. The owner knows it because they made it, and other devices learn its tip by pairing.

**Checking an entry** against the one before it:

1. Its number is one higher, and `previous` in its box is the digest of the entry before it.
2. The head statement and plan, when present, name the exact previous record, vault, epoch and cover digest. The plan's cover digest equals the new record's.
3. The signer's keys produce the device ID in the head statement, and that device is allowed to sign.
4. Every signature verifies, and the required approvals are present under keys named by the **previous** record. Refuse extra approvals.
5. The new record is exactly the one this change produces.
6. Handovers name exactly the kept devices other than the one that rotates. No other entry has any.

### Changing the root

The owner lists every device that stays. The device making the change draws the new root and puts one **handover** in the entry for each other device that stays, writers and readers alike:

```
handover = CBOR [device ID, kem, sealed]
secret, kem = ENCAP(that device's KEM key)
sealed      = SEAL(secret ‖ old root, "handover", kem,
                   vault ‖ device ID ‖ new root commitment ‖ u64(entry number), new root)
```

Take each KEM key from the control box and check that it produces the device ID in the owner record.

**What a kept device does.** It opens the entry with the old root through the second slot and checks the change like any other. It opens its handover, compares the new root with the commitment in the new record, and checks that the new root opens the first slot to the same entry key. Then it stores the new root in its own unlock box and erases the old one. It needs no owner present, and it can catch up after several changes in a row.

**A device that isn't on the list** can read that entry and see that it was removed. It gets no handover, so it can't open anything written later, apart from an [exposed locker](#exposed-lockers) that hasn't been renewed. It must tell its user.

- **Nothing is kept by default.** Show the name and last activity of each device and ask the owner to choose. Every approver must see the same list. After a theft, keep only devices the owner has in hand and trusts.
- **What this stops.** A stolen device that is left off the list never learns the new root, even with the old root and its own keys. Even if both encryption methods fail, someone who never had the old root learns nothing.
- **What it doesn't stop.** Keeping a device that someone else controls gives them the new root. If both methods fail, a removed device can use the old root to read the new one.
- **A bad handover** can't change what a device accepts, because the commitment is signed. It only locks that device out. The device keeps its last good version and asks to be paired again.

**What must be sealed again.** The cover, control box, folders, [sharing box](objects.md#sharing-box), activity boxes, and the books and items of every ordinary locker, all with fresh salts. Give each item a new data key. Seal each file again with a new ID and key. Large files may follow in later saves, but show them as exposed until they are done. Seal each activity log again from its oldest page to its newest, keeping the numbers, signed bytes and signatures and updating only the addresses. Lockers with an extra lock keep their boxes and key slots, unless they are renewed in the same change.

#### Exposed lockers

A device that ever opened a locker with an extra lock may have kept that locker's key. The root isn't part of that key, so changing the root doesn't shut the device out of that locker. If it can still reach storage, it could read what is saved there later.

- **Mark them.** Any change that blocks a device (actions 4, 7 and 8) must set field 5 on every locker that keeps its key slot. This doesn't need the locker to be open. A root change that keeps every device needn't mark anything.
- **Nothing new goes in while the mark is there.** Refuse a cover sheet that changes the book of a marked locker, or removes the mark, while the key slot stays the same.
- **Renew it when it is next opened.** Draw a new extra secret and a new locker key. Seal the book, items, trashed items and files again with new data keys and file keys. Write the new key slot and book link, drop the mark, and make a new [lock kit](../protocols/recovery.md#lock-kits). Other devices enter the new kit once.
- **What was already inside** may have been read. Change those passwords too.

A client shows marked lockers as exposed. The marking rule compares two cover sheets, so only a device that has both can check it.

**Recovery** makes a new root too, but keeps no other device. Its entry has no handovers. Older devices can open it with the old root and see that they were replaced.

Erase the old root once the new vault is saved and its backup checked.

### Keeping entries

Keep entries for at least 90 days, and always keep the newest one. A device that was away longer must be paired again.

### Cleaning up boxes

**For a known box, require evidence of replacement before deletion.** It must have seen the box in an older version of the vault, and no version that is still kept may use it. That covers trash, entries inside the 90 days and saves in progress. Follow items to their files.

**Keep an unexplained box unless it meets the exception below.** It may belong to a locker whose extra lock is closed, or to a save that another device hasn't finished. Deleting everything that seems unused would destroy those boxes.

A box that nobody can explain may be deleted only by a device that has opened every locker, and only if it has seen the box unused for more than 30 days. Record a clean-up with action 9 before deleting anything.

[Format index](../README.md)
