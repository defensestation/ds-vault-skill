# Working offline

Use the ordinary save whenever the register and enough stores are reachable, even without internet access. If storage is unreachable, an interactive app can keep working on a device that has already opened the vault. A missing register, denied access, a rollback or a failed check is still an error. Never turn one into an offline save.

1. **Read the last accepted version.** Unlock normally, show when the device last synced and check cached boxes against that version. Keep the usual locks, permissions and activity rules. Show unavailable items as such. Changes on other devices, including lost access, may be unknown until the next sync.
2. **Keep one encrypted draft per item.** A writer may add, edit or move an ordinary item to the trash if the last verified state permits it. Keep the vault, device, locker and item IDs, the original book entry (absent for an add) and the proposed change together. Protect drafts like the item, including any extra lock. Keep them across restarts outside the disposable cache. Only after the local write succeeds, show **Saved on this device · Waiting to sync**. Let the person see the draft after unlocking. Losing the device can lose the draft.
3. **Retry at the next normal sync while unlocked.** Check the latest history and access first. Use the [rule for an unclear result](../core/storage.md#register), recording which draft revision each attempted save includes. Clear only confirmed revisions or ones the person discards. If the item was changed, renamed or deleted elsewhere, keep the draft and show the conflict. Never overwrite or restore it automatically. Ask before sharing a draft with a changed set of members. Otherwise apply the change to the latest version through the ordinary save, repeating the checks if another writer wins.

Drafts only change the local view. They never change a password at a website, grant access, execute an approval, rotate a key or count as a successful save for another program. They add no boxes, register operations or background polling to the protocol.

[Format index](../README.md)
