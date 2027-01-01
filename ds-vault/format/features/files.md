# Files

Any item can carry files. A note with no values and one file is a stored document. The item holds each file's name, size, key and list of pieces, so opening the vault doesn't fetch any file.

- **Limit.** A file is at most 100,000,000 bytes. The item must still fit in its box, which leaves room for about 12 files of that size, or many small ones.
- **ID and key.** Both are 32 random bytes, and each file gets its own.
- **A file never changes.** New contents are a new file with a new ID and key. A new name keeps both.

**Pieces.** One piece holds up to 1,048,516 bytes, which is the largest box less 60 bytes.

```
needed = the larger of 1 and size ÷ 1,048,516, rounded up
step   = the largest power of 2 with step × 4 ≤ needed, or 1
count  = needed rounded up to a multiple of step
```

If `count` is 1, use the smallest box that fits. Otherwise every box is 1,048,576 bytes. Fill the pieces in order. Those left over are empty. Storage therefore can't see the exact size, and the padding never adds more than a quarter to the number of pieces. It can still count the pieces, and it sees that they arrive together.

**Reading.** Check the size limit and the number of digests before fetching anything. For each piece, check the box size and digest, open it with the file ID and its number, and check that it holds exactly the bytes expected at that position. Don't present a file as complete until every piece has passed.

**Names** are 1 to 255 bytes. Refuse `/`, `\`, control characters, characters that change text direction, `.` and `..`. A name is only a label. Never open or run a file by itself, and warn before saving one that can run.

**Saving.** Put every piece before the item box. If the save is given up, the device that made the pieces may delete them.

**Copies of the key.** Whoever can open an item can open its files, now and later, from any stored copy. Seal a file again with a new ID and key when its item moves to another vault or into a locker with an extra lock.

[Format index](../README.md)
