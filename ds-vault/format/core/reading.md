# 11. Reading in order

A reader must do these steps in this order and stop at the first failure.

1. Read the register to get the tip.
2. Compare it with the last tip this device accepted. A lower number is a rollback. The same number with a different digest is a **fork**. Refuse both, keep the last good version, and warn the owner.
3. Fetch the newest entry by digest and check its size, digest and header. Follow `previous` back to the last accepted entry in the same way. If the chain doesn't reach it, refuse the tip as a fork.
4. Open and check each entry, oldest first, by the rules in section 6. Try the first slot, then the second. If only the second opens, the root changed, so [take the new root](history.md#changing-the-root) before going on.
5. Store the verified tip and owner record durably before acting on them. Retain the latest verified head statement too, or retrieve it through the accepted digest chain when needed. If the tip is unchanged or only administrative entries without a head were added, the previous head still applies. Never skip the cover comparison when a head is unavailable.
6. Fetch the cover sheet, check its digest and open it. Its sequence and previous digest must match the last head statement.
7. Open the control box. Its devices must include every writer and reader, with keys that produce their IDs.
8. For any other box: fetch by digest, check size, digest and header, open it with the linked context, and then parse. Repeated fields must agree, including IDs, versions, item kinds and destinations.

**If the register holds something invalid**, the device keeps its last good version and says so. A live writer may replace the invalid value from the slot that holds it.

A failed copy may be fetched from another provider. Don't report which check failed to a backend.

**A device with no history** can't detect an old copy alone. It must start from a tip received by pairing, or compare the register with at least one independent [mirror](../backends/registers.md#mirrors). An owner who has only a kit and no mirror should compare what the vault shows, such as its newest change, with what they remember.

**Where it starts.** Walk back from the tip through `previous` while the entries are there and open with this root. Stop at entry 1, or at the entry that made this root, which opens through the first slot only. Older entries may have been cleaned up, so stop there too. Start at the oldest entry found that has a head statement. Entry 1 is checked [as described](history.md#entry). For any other, check that the head statement is signed by a writer in its record, that it names that record's vault, sequence and cover sheet, and that the root matches the commitment. Check every later entry in the usual way. If nothing opens, or the root was changed later, refuse. The kit is for another vault or was replaced.

[Format index](../README.md)
