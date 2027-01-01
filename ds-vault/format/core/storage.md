# 12. Backends

A backend is **not trusted**. It can lose, delay, withhold or replay data. It sees sizes, times and network addresses. It must never receive the root, a password or an approval key.

### Box store

| Operation | Rule |
|---|---|
| `put(address, bytes)` | The address is the digest of the bytes. Repeating it is harmless. A store should refuse other bytes. |
| `get(address)` | The client checks the digest and tries another store if it fails. |
| `delete(address)` | Optional. Only after the clean-up rules allow it. |

### Register

A register holds one value for a vault.

```
tip (56)            = u64(entry number) ‖ entry digest(48)
register value (64) = u64(slot) ‖ tip
```

| Operation | Rule |
|---|---|
| `read()` | Returns the slot and tip |
| `swap(expected slot, new tip)` | Replaces the tip and adds 1 to the slot, **only if** the slot still equals the expected one, in one step |

The first value has slot 1. Slots and entry numbers are separate, so an invalid tip uses up a slot and not an entry number. **The slot isn't signed, so never judge a rollback by it.** Only the tip and the history behind it count. Use the slot from the latest read for the next swap, even if an earlier read showed a higher one. If the answer to a swap is lost, read again. Never assume that it failed.

**To save:** put every new box, including the entry. Read them back from the required number of stores. Then swap. The save counts at the swap. If it is refused, read the new history, reapply the change and make a new entry.

**What an ordinary save writes.** Only what changed, plus three boxes that every save has:

| Box | When | Rule |
|---|---|---|
| Item | Its contents changed | Version + 1 with a new data key, `Changed at` set to now. Security revision + 1 when section 5 asks for it. A new item starts at version 1 and revision 1, with a random ID. |
| Book | Any item in the locker was added, removed, changed or renamed | Version + 1. A new name alone changes the book and not the item. |
| Control, folders or sharing | Their contents changed | Version + 1 |
| Activity | Always | The next page of the saving device's log, with the item ID and action 10 for each item changed, or 11 for each item deleted. A device with no log starts at number 1. |
| Cover sheet | Always | Sequence + 1, the previous cover's digest, the new links and the new activity head. Links to everything else stay the same. |
| Entry | Always | The new owner record, head statement and signature |

- Draw a fresh salt for every box. If the save is refused and made again, draw new salts and keys for that too.
- Return or upload no other box. A box that nothing links to can't be explained later.
- **Don't save** if the device isn't a live writer, the vault is frozen, the edit would change the book of a closed or [exposed](history.md#exposed-lockers) locker without renewing it, or a check in section 11 failed.
- Changing a password may keep the old one as a value in state 3. Exactly one value with that label is then in state 2.
- Every other change with a new cover sheet also adds an activity page.
- **An unclear result.** A device can lock, stop or lose the connection after the swap and before it hears the answer. Before the swap, note the digest of the new activity page and which waiting openings are in it. When the device next reads the vault, its own activity head shows whether that save counted. If it did, drop those openings from the waiting list and forget the note, along with any other notes. Otherwise keep the openings and the note, because a slow swap can still arrive later. A new try adds its own note beside the old one. Tell the person what really happened, or that it isn't known yet. Never report a save as failed without looking.

For interactive clients see [working offline](../features/offline.md).

### Several stores

A vault has **one** register and one or more box stores, of any mix of types. The owner record says which stores are in use and how many must have every box. That number is at least 1 and no more than the number of stores.

**A store counts once.** Two buckets in one account, or two folders on one disk, fail together. A client must ask whether the stores are independent and say so if they aren't. It can't check this.

**Saving.** Put every new box in every store in use. Read them back. When at least the needed number of stores returned **all** of them, swap. If fewer did, don't swap and say which store is missing. A store that didn't take the boxes is **behind**: note it, tell the owner, and bring it up to date later.

**A client that can't do this must not save.** If the vault needs more copies than the client can write and read back, it may open the vault but not change it. One that writes a single copy would break the owner's rule without anyone noticing.

**Reading.** Try the stores in order. If one is missing a box, returns other bytes or doesn't answer, try the next. Only the digest decides.

**Checking and repairing.** At the owner's request, and at least every 30 days, ask every store for every box that the vault uses and check its digest. Put a missing or damaged one back from a good copy, then read it again. Repair works on stores in use and needs no approval, because it changes nothing in the vault. A store that sees a repair can tell which box was damaged.

**A store that doesn't answer isn't a loss.** A box is lost only when every store in use has answered and none has a good copy. Only then offer [action 5](history.md#plans-and-approvals).

**Adding a store**

1. Draw a provider ID and list the [place](#places) in an ordinary save. If an earlier try already listed this address and it isn't in use, use that ID again. One address must never be two stores.
2. Copy every box that the vault uses, with the entries that are still kept, to the new store and read each one back. A closed extra lock hides which boxes its locker uses. Open those lockers first, or copy everything the old store lists. Otherwise stop here.
3. Show the address and the new number of copies to the people who approve. Then make action 2. Nothing counts on the new store before that.
4. If someone saves in between, copy what is new and make a new plan.

**Removing a store, or needing fewer copies,** is action 2 as well. First check that the stores that stay have every box, in the number that is needed afterwards. This also works while the removed store is down. Its old copies stay there until someone deletes them, and still open with the root of that time.

**Approval keys.** Action 2 needs a key for role 3, and role 4 as well for fewer copies. At setup, a client should give roles 3, 4 and 5 to the separate approval key. Missing roles can be added through [ChangeRoles](history.md#changing-administrative-roles) or recovery.

### Places

The owner record names the register and the stores only by ID. **Field 10 of the control box says where they are,** so that each device can find a new one by itself.

| Field | Contents |
|---|---|
| ID | A register ID for roles 1 and 3, a provider ID for role 2. No ID appears twice. |
| Role | 1 register, 2 store, 3 mirror |
| Type | From the [table](../backends/README.md#what-each-backend-can-do) |
| Address | Text that isn't empty. Never a login or a token. |

- **When it's needed.** A vault with more than one store or with a mirror must have this field. Others should. List a new register or store **before** the action that starts to use it. Those actions don't change the cover sheet.
- **An ID never moves.** Compare the list with the one in the last vault that this device accepted. Refuse it if an ID in both has another role, type or address, or if an ID is gone that the owner record still names. A move needs a new ID, and with it the approval for relocation. Otherwise one stolen device could redirect everyone's boxes with an ordinary save. A device with no history can't check this. It relies on the location card and on the device that added it.
- **Listing isn't using.** Use a register or store only if the owner record names it. A listed store that isn't in use gets no boxes, except while it is being added.
- **Mirrors aren't in the owner record.** Any live writer can list one or drop it. Tell the owner on every device when that happens.
- **Logins stay on each device,** tied to the address they were made for. Never send one to another address. A device without a login for a store in use asks its person for one. Until then it counts that store as not answering.
- **When a place changes,** ask the owner to print a new [location card](#location-card). It is made from these fields.

### Moving to another register

Make the move entry as usual. With a handoff, swap it into the old register first, where the change counts, then create the new register with the same tip. With a fence, shut the old register first, and the change counts when the new one is created. List the new register in [places](#places) first, or the other devices won't find it. A device that finds a move entry continues at the register named in it. Print a new location card.

### Location card

CBOR: `1` vault ID, `2` main register as `[register ID, type, address]`, `3` mirrors as an array of the same, `4` stores as an array of `[provider ID, type, address]`. Addresses are text and types come from the [backend table](../backends/README.md). It must not contain a password or access token. A forged card can hide updates or lead to the wrong place, but it can't make a false vault open.

### Limits of a register that checks nothing

- **It can't enforce expiry.** Nothing proves when a swap happened. To cancel an unused approval, make any other change, because the approval names the exact record it was for.
- **It can show different devices different histories.** Each device's history stays valid by itself. The split shows when devices compare tips or check a mirror, and no later update can hide it.
- **Anyone with write access can block saves.** They can't forge one.

[Format index](../README.md)
