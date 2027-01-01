# 10. Adding a device

1. The new device creates its keys and a random 32-byte **pairing secret**. It shows a QR code holding CBOR `[1, device ID, pairing secret]`.
2. The new device sends its two public keys over any channel. The sponsor scans the code and checks that the keys match the device ID.
3. The new device scans a code from the sponsor holding `[2, sponsor device ID, vault ID]`.
4. The enrollment plan is approved and committed.
5. The sponsor then sends the root:

```
statement = CBOR: 1 vault ID, 2 sponsor device ID, 3 new device ID, 4 epoch after enrollment, 5 tip (56 bytes)
secret, kem = ENCAP(new device KEM key)
sealed    = SEAL(secret ‖ pairing secret, "pairing", kem, statement, root)
message   = CBOR [statement, kem, sealed, sponsor signing key, sponsor KEM key, signature]
signature = SIGN(sponsor, "pairing", CBOR [statement, kem, sealed])
```

Before opening it, the new device checks that the two keys produce the sponsor device ID **from the code it scanned**, that the signature is valid, and that the statement names that sponsor, that vault and itself. Refuse the message otherwise.

The pairing secret travels only by camera. Someone who records the network traffic can't recover the root later, even if both encryption methods fail, unless they also saw the code. Use the code once and erase it. Without a camera, type the full device ID and secret, or use a trusted cable. **Don't replace this with a short comparison number.**

The [tip](../core/storage.md#register) names the entry that enrolled the device. The new device starts its history there and checks the root against the commitment in that record before using it. The sponsor also sends the [location card](../core/storage.md#location-card).

### Shared vaults

A family or team shares **one vault with its own root**, apart from everyone's personal vault. Each device joins as a writer or [read-only member](#read-only-members). Never put a personal vault's root, kit or keys into a shared one.

- **Everyone in it can read everything** outside lockers with an extra lock, and everyone except [read-only members](#read-only-members) can change it. A group that should see less gets its own vault.
- **Names.** Field 6 of a device in the control box says whose it is, with their person ID from [section 9](sharing.md#your-sharing-identity). Show people first and their devices below. It is a label and gives no rights. An ordinary save sets it, so a member could mislabel a device. Whoever approves a removal must therefore see the devices too.
- **Your other devices.** List the vault in field 6 of your own [sharing box](../core/objects.md#sharing-box). A new phone then shows every team it could join, and each team still approves it.
- **Putting an item in.** Copy it as a new item with a new ID and new keys. Then ask whether to move the original to the trash, so that nobody edits the wrong one.
- **Who approves.** The owner and membership keys belong to two different people where possible. A team should also set up freezing, with the keys for roles 7 and 9 kept off its devices.
- **When someone leaves,** [change the root](../core/history.md#changing-the-root) and leave all their devices off the list. Removing a device alone stops it saving, but not reading. Then change the passwords they could open.
- **Tell members** what the activity log shows about them before they join.

### Read-only members

A **reader** is a device in field 18 of the owner record. It is added like any other device, with action 13 in place of action 3, and it gets the root in the same way. It also needs an entry in field 1 of the control box.

- **What it can do.** Open and use every item outside lockers with an extra lock, follow the history, and take part in a change of root.
- **What it can't do.** Save anything. Every client refuses an entry whose head or `plan/writer` or `plan/cosigner` approval comes from a reader.
- **Give it a storage login that can only read.** Its missing signature stops a false save, but a login that can write could still delete boxes or overwrite the register. Without separate logins, say so before adding a reader. When a writer becomes a reader, replace its login.
- **Its openings aren't logged,** because the log is part of a save. Say so to the owner, and never show a reader's silence as "opened nothing".
- **It still sees the passwords,** and it holds the root. When it leaves, [change the root](../core/history.md#changing-the-root) and then the passwords, as for any member.
- It can't be a [host](services.md) or a trusted person for the same vault.

[Format index](../README.md)
