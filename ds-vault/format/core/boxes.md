# 4. Boxes

Everything in storage is a box. A box's address is the plain SHA-384 digest of all its bytes, written in lowercase hexadecimal where a name is needed.

```
header (8)  = "VLTB" ‖ 0x01 ‖ kind ‖ suite ‖ 0x00
context     = header ‖ vault(32) ‖ object(32) ‖ u64(version)
```

| Kind | Box | Sealed under | Object | Version |
|---|---|---|---|---|
| 1 | Cover sheet | Cover key | zero(32) | Sequence of this vault version |
| 2 | Book | Book key | Locker ID | Book version |
| 3 | Item | Data key | Item ID | Item version |
| 4 | Control | Control key | zero(32) | Control version |
| 5 | Folders | Folder key | zero(32) | Folder version |
| 6 | Activity | Activity key | Device ID | Number of this box in the device's chain |
| 7 | Entry | A fresh entry key, see [below](#entry-boxes) | zero(32) | Number of this entry in the vault's history |
| 8 | Piece of a [file](../features/files.md#files) | File key | File ID | Number of this piece, from 1 |
| 9 | [Sharing](objects.md#sharing-box) | Sharing key | zero(32) | Sharing version |

Versions start at 1 and rise by one with each change. The object and version are **not** stored in the clear. A reader takes them from the link it followed, so a box moved to another place fails to open.

```
kinds 1, 2, 4, 5, 6, 9: header ‖ salt(32) ‖ SEAL(key, "box", salt, context, padded body)
item:                   header ‖ salt(32) ‖ SEAL(wrapping key, "data", salt, context, data key)
                                          ‖ SEAL(data key, "box", salt, context, padded body)

padded body = u32(length of body) ‖ body ‖ zero bytes
```

Kinds 1 to 7 and 9 hold a CBOR body. A piece uses the same layout as a book, and its body is raw bytes from the file.

The wrapped data key is 48 bytes. The overhead is 56 bytes, 104 for an item and 248 for an entry.

#### Entry boxes

An entry must open for a device that holds the root from **before** a change and for one that holds the root from **after** it. Its key is therefore sealed twice.

```
entry key      = 32 random bytes, fresh for every entry box
entry context  = context ‖ previous(48)
check          = HASH("entry-key", salt ‖ entry key)

entry box = header(8) ‖ previous(48) ‖ salt(32) ‖ check(48)
          ‖ SEAL(record key after,  "entry-after",  salt, entry context, entry key)
          ‖ SEAL(record key before, "entry-before", salt, entry context, entry key)
          ‖ SEAL(entry key, "box", salt, entry context, padded body)
```

- **`previous`** is the digest of the entry before, or `zero(48)` in entry 1. It is in the clear so that a device can walk back to its last accepted entry before it can open the newer ones. Storage can therefore see the order of the entries. A register already sees it.
- **Every entry has both slots**, in this order. When the root doesn't change, both use the same root. The two kinds of entry then look alike from outside.
- **Always compare `check`** after opening a slot. AES-GCM alone lets a dishonest writer build one box that shows different contents under different keys. The check rules that out, so one digest means one entry for every reader.

**Sizes.** The total box size must be one of these. Choose the padding so the box fits exactly.

| Kind | Allowed sizes in bytes |
|---|---|
| Item | 4,096 · 16,384 · 65,536 |
| Activity | 16,384 |
| Cover, control, folders, sharing | 16,384, then doubling up to 16,777,216 |
| Book | 65,536, then doubling up to 16,777,216 |
| Entry | 32,768, then doubling up to 1,048,576 |
| Piece | 16,384 · 65,536 · 262,144 · 1,048,576 |

Use the smallest size that fits, and never a smaller size than the same object's previous version. Entries are the exception and may shrink again. An ordinary save always fits the smallest entry size, and a larger one hints at a change that needed several approvals. Refuse any other size, a length that exceeds the box, or padding that isn't zero.

**Links.** A link is the CBOR array `[digest, version]`.

[Format index](../README.md)
