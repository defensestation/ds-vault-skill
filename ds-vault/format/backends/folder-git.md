# Folder and Git layout

```
vaults-1/<register ID in hex>/register                       the 64-byte value
vaults-1/<register ID in hex>/boxes/<first 2 hex>/<96 hex>   one box
```

**Folder.** Take an exclusive lock, compare the slot, write a temporary file, flush it and rename it over `register`.

**Git.** A swap is one commit on top of the commit that was read, pushed without force. It contains the new `register` file and may contain the new boxes. If the push is rejected, read again. Never merge or force. Mark both file types as binary. Use the same neutral author and message for every commit, and a private repository.

- Git keeps old boxes in its history, so clean-up doesn't remove them. [GitHub says](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository) removed data can also remain in forks, clones and cached views.
- GitHub recommends [under 1 GB per repository](https://docs.github.com/en/repositories/working-with-files/managing-large-files/about-large-files-on-github) and [at most 6 pushes a minute](https://docs.github.com/en/repositories/creating-and-managing-repositories/repository-limits). A small save adds about 132 KiB, so 1 GiB holds roughly 7,900 saves.
- Files make a repository grow quickly, and deleted ones stay in its history. Suggest another store for anything over a few megabytes.
- Whoever controls the account can rewrite the branch. Devices with history refuse the result.

[Format index](../README.md)
