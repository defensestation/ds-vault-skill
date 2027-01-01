# 13. Hiding activity

This optional mode hides which member sent something, and whether anyone did, from the place that stores the result. It carries **deliveries** from section 9. It doesn't carry whole vault saves.

A group agrees on one schedule. In each round every member sends the same number of bytes, with filler when there is nothing to send. A **relay** mixes the contributions and publishes one package of fixed size at the set time.

```
round header  = "VLTP" ‖ 0x01 ‖ 0x00 ‖ suite ‖ 0x00 ‖ group ID(32)
              ‖ u32(slot size) ‖ u32(slots per member) ‖ u32(members) ‖ u64(round)

slot          = salt(32) ‖ SEAL(channel key, "slot", salt, round header, padded message)
padded message = u32(length) ‖ message ‖ zero bytes            length 0 means filler
contribution  = salt(32) ‖ SEAL(member key, "ingress", salt, round header, the member's slots)
publication   = every slot in random order ‖ SIGN(relay, "round", round header ‖ slots)
```

- The channel key is 32 random bytes shared by the sender and its recipients. The relay never has it. The member key is 32 random bytes shared by one member and the relay.
- Slots are 16,384 or 65,536 bytes. A publication is at most 8 MiB. Groups have 2 to 256 members.
- The relay replaces a missing or invalid contribution with random bytes of the same size. It uses each round number once. If the package isn't ready on time, it skips the round and never sends it late.
- Every member downloads the whole publication, checks the signature and tries its channel keys on every slot.
- Members send at times that don't depend on use, and never retry early or contact storage directly.

**What remains visible.** The relay sees who connects and when. Someone watching the whole network may too. Storage sees the group's schedule. A small group hides little.

[Format index](../README.md)
