# Object storage

Use the [folder layout](folder-git.md) as object names, under a prefix the owner chooses. The address in the location card is the HTTPS address of the bucket and prefix, with no key or signature in it. The [Amazon S3 rules](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html) are:

| Operation | Request |
|---|---|
| Put a box | `PutObject` with `If-None-Match: *`. A 412 means that the object exists. Read it and check its digest. |
| Create the register | `PutObject` of the 64-byte value with `If-None-Match: *`. A 412 means that it exists. |
| Read the register | `GetObject`. Keep the ETag from the **same** response as the value. |
| Swap | Check the slot in the value you read, then `PutObject` with `If-Match` and that ETag |

- **412 on a swap** means that another device won. **409** means that two requests met. For both, and after a lost reply, read the register again before doing anything else.
- **404 on a swap** means that the register has gone. Amazon's guide suggests uploading again, but **never do that here.** It would erase the proof of a rollback. Stop and warn the owner.
- The slot rises with each swap, so the bytes never repeat and an old ETag can't match again.
- Block public access. Use a bucket policy that refuses writes without a condition and refuses to delete the register. Give each device its own revocable key, limited to the prefix.
- With versioning on, deleted boxes stay as old versions. Clean-up then needs a lifecycle rule.
- Other services copy the S3 interface but may ignore the conditions. **Such a service would lose updates without an error.** Run the swap test against the real service before using it as a register.

[Format index](../README.md)
