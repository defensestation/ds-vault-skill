# What each backend can do

| Type | Backend | Box store | Register |
|---|---|---|---|
| 1 | Folder | Yes | Yes, on one computer or a server with working locks |
| 2 | Git repository | Yes, for small vaults | Yes, when forced pushes are off |
| 3 | Hosted service | Yes | Yes |
| 4 | Peer network | Yes, if enough peers keep copies | **No** |
| 5 | Ledger (blockchain) | **Don't** | Yes, after the network treats the change as final |
| 6 | Witness group | No | Yes |
| 7 | Object storage with conditional writes, such as Amazon S3 | Yes | Yes |
| 64 and above | Anything else | If it follows the [storage interface](../core/storage.md) | If it follows the [storage interface](../core/storage.md) |

A builder may connect any other service under a type of 64 or above. Its address starts with a name the builder controls, such as `example.com/store:`, so two builders can't mistake each other's services. A client that doesn't know the type says so and stops. It never guesses.

**A synced folder is a box store only.** Dropbox, iCloud Drive and similar tools keep two copies after a conflict, so they can't run a register.

## Implementations

[Folder and Git](folder-git.md) · [Object storage](object-storage.md) · [Hosted service](hosted.md) · [Ledger, witnesses and mirrors](registers.md)

[Format index](../README.md)
