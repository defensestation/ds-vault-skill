# 2. Identities

```
device ID       = first 32 bytes of HASH("device", signing public key ‖ KEM key)
root commitment = HASH("root", vault ID ‖ root)
key digest      = HASH("approver", signing public key)         for approval, recovery and witness keys
```

The signing key is an encoded ML-DSA-87 public key of 2,592 bytes. The [KEM key](encoding.md#two-methods-for-every-sealed-key) is 1,600 bytes and holds an ML-KEM-1024 key and an X25519 key. The device ID covers all of them, so none can be swapped alone. Each device creates its own keys. The root is 32 random bytes and is never derived from a password.

## 3. Keys

```
cover key    = KDF(root, "cover",    vault, 32)
control key  = KDF(root, "control",  vault, 32)
folder key   = KDF(root, "folders",  vault, 32)
activity key = KDF(root, "activity", vault, 32)
record key   = KDF(root, "record",   vault, 32)
sharing key  = KDF(root, "sharing",  vault, 32)

locker key   = KDF(root, "locker",   vault ‖ locker, 32)          ordinary locker
             = 32 random bytes, stored in a key slot               locker with an extra lock

book key     = KDF(locker key, "book", vault ‖ locker, 32)
wrapping key = KDF(locker key, "wrap", vault ‖ locker ‖ item ‖ u64(version), 32)
data key     = 32 random bytes for each item version
```

**Key slot.** For a locker with an extra lock, let E be its extra secret, 32 random bytes with their own [backup](../protocols/recovery.md#lock-kits).

```
key slot (80 bytes) = salt(32) ‖ SEAL(E, "slot", salt, vault ‖ locker, locker key)
```

The slot sits inside the cover sheet, so opening it needs the root **and** E. A writer must never wrap that locker key under the root alone. Changing the root moves the same slot into a new cover sheet without needing E.

[Format index](../README.md)
