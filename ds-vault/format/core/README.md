# Core

Core defines what every client accepting the same vault change must agree on. A storage adapter can implement just the [storage interface](storage.md). A caller can use a [protocol](../protocols/README.md) without opening the vault.

Apply the [runtime protections](runtime.md) before handling secrets, including in callers that never read a vault.

## Follow one read

1. Read the current tip from the [register](storage.md#register). Compare it with the last tip accepted on this device. Follow the [reading order](reading.md) even when storage says the data is current.
2. Verify the [history](history.md), including any changes of membership, approval roles or root. Use the [encoding](encoding.md), [keys](keys.md) and [box layouts](boxes.md) for every authenticated object.
3. The owner record identifies the cover sheet. It lists the lockers and the links to control data, folders and activity. Each locker has a book. Each book entry points to an item. See [object layouts](objects.md). A locker with an unavailable extra secret stays closed.
4. Check the contents against their links and the structural rules for each type. A client may verify a passkey without offering sign-in. The rules for using it are in [features](../features/README.md).

## Before writing

Check the [release and migration rules](releases.md) before changing formats. Version 1 defines no incompatible migration.

Use stable item IDs. Display names can repeat. Check the writer's authority and the [save rules](storage.md#register). Preserve the original book entry and encrypted boxes of every item outside the change. Preserve [unknown optional fields](encoding.md#cbor) on objects you rewrite.

Stop on unknown required fields or history actions. If an operation needs a check or transformation the client cannot perform safely, decline the operation. This includes rewriting keys, moving data and deleting old boxes. Never drop a record to make an edit possible.

[Device unlock](unlock.md) describes local access to the root. [Recovery](../protocols/recovery.md) and [device pairing](../protocols/devices.md) are separate ways of gaining access. See the [compatibility table](../README.md#14-compatibility) for the scope of each claim.
