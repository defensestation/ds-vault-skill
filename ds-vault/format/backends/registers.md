# Ledger

Store only the 64-byte value, under the register ID and a dedicated account. Never store a box or an entry. Everyone can see when it changes, permanently. The ledger's own signatures may be weaker than suite 1. Someone who breaks them could change the tip but couldn't forge an entry.

### Witness group

```
group       = CBOR [needed, [witness key digests, sorted]]
register ID = first 32 bytes of HASH("witnesses", group)
statement   = CBOR [register ID, slot, tip]
certificate = CBOR [group, statement, [[signing public key, signature], ...]]
```

Witnesses sign the statement with purpose `witness`. The register ID in the statement is the group's own. A reader needs the stated number of valid signatures from **different** members. A witness must store its choice before replying, and sign at most one tip for each slot.

| Members | Needed | Safe while | Still works while |
|---|---|---|---|
| 3 | 2 | No member lies | 1 is offline |
| 4 | 3 | At most 1 lies | 1 is offline |
| 7 | 5 | At most 2 lie | 2 are offline |

Two tips can't both be certified while twice the number needed is greater than members plus liars. Members that split their votes can get stuck. The group must use an established agreement protocol to choose the tip, such as Raft when members only crash or a Byzantine protocol when they may lie. **Don't invent one.**

### Mirrors

A mirror is another register, run by someone else, that receives each tip after the swap. It can lag behind. If a mirror is **ahead** of the main register, or holds a different digest for the same number, refuse the main register and warn the owner. One honest, up-to-date mirror is enough to expose an old copy. If every source colludes, nothing exposes it.

Before writing to a mirror, read it. Write only if its tip is part of the history that leads to the new one, and never put an older tip over a newer one. A mirror that can't be reached doesn't stop a save. A mirror is never used in place of the register. That needs action 1.

[Format index](../README.md)
