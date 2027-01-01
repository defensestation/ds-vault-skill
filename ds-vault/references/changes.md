# Devices, teams and changes that need approval

Read sections 6, 8 and 10 of the format first. The client must already pass `test-client.mjs`, `test-save.mjs` and `test-app.mjs`.

An ordinary save needs one device. Everything here also needs approvals: signatures by separate keys over one **plan** that names the exact change. Build it in two steps.

## Step 1: make each change

| Request | Given | Answer |
|---|---|---|
| `change` | The same as `save`, with `change` in place of `changes`, and `keys` | `boxes` with only the new ones, and the new `tip` |

- **`device`** also has its 96-byte `kemSeed`. **`accepted`** is missing if this device has no history. It then finds [where to start](client.md).
- **`keys`** holds what the people who agreed can sign with, under the names of the approver roles in the format: `owner`, `membership`, `relocation`, `fewer-copies`, `loss`, `independent`, `resolution`, `handoff` and `fence`. Others are `recovery`, `newRecovery`, `newApprover`, `otherApprover` and `cosigner`, which is a second device. Each has a `signingSeed` and a `signingKey`.
- **A name proves nothing.** Compare each key's digest with the owner record, and refuse if one is wrong or missing. Never sign with a key for a role that it doesn't hold.
- **Give the separate approval key roles 3, 4 and 5 at setup** as well as 2 and 6. Adding a store needs role 3. A missing role can be added through ChangeRoles or recovery.
- If the program can't make a change at all, answer `{"unsupported": true}`. The tester counts it as not tested.

| `do` | Other fields | Notes |
|---|---|---|
| `enroll` | `device`: `id`, `name`, `signingKey`, `kemKey`, and its `signingSeed` to agree | Never one that was blocked |
| `add-reader` | As for `enroll` | A member who can only read. A device that could save loses that. |
| `remove` | `device`: ID | It can still read. Prefer `rotate`. |
| `rotate` | `keep`: IDs, `credential`: the new recovery credential, and `keepReaders`: IDs of the readers that stay, if any | Also answer the new `root` |
| `renew` | `locker` | An ordinary save. Also answer `extraSecret` and `halves` of a new lock kit. |
| `recovery` | `profile` 0, 1 or 3, and `dealing` for 3 | All three Family or five Business trustees go in `newPeople`. A change from profile 3 also needs the current threshold in `people`. |
| `recover` | `credential`, and `approvers` as `[role, key digest]` pairs if they change | `device` is the new one. Trusted people who agreed are in `people`. Also answer `root`. |
| `replace-key` | `lost`: key digest | The new key is `newApprover` |
| `change-roles` | `approvers` is the complete sorted list of `[role, key digest]` pairs | Use `keys.owner` and `keys.otherApprover` or the current recovery authority in addition to the owner. Top-level `newApprovers` is an array with one signing key per recipient gaining roles. |
| `freeze`, `reconcile`, `clean-up` | | |
| `move` | `register`, `with`: `handoff` or `fence` | |
| `storage` | `copies`, `providers` | |
| `accept-loss` | `lost`, `replaced`: digests | |

```sh
node scripts/test-change.mjs -- <your program>
```

In the product, the approver keys are **not** all in one program. Each approver sees the change in plain words on their own device or security key and signs there. The plan travels to them and the signature comes back. Only the test adapter holds them together.

For `recover`, verify the [complete source](../format/protocols/recovery.md#complete-recovery) before preparing the plan. This applies to kits and both trustee presets. A missing required box means `{"refused":true}` with no new root, boxes or tip. Even the owner and loss keys together cannot override this. A live writer may use `accept-loss` separately. Restart recovery against the new tip after that change.

For [ChangeRoles](../format/core/history.md#changing-administrative-roles) show who gains and loses each role. The writer builds the plan. Approvers should check the previous assignments against the plan's record digest and confirm each recipient's key through a trusted channel. Send only the information needed to review and sign the plan. Never send the writer's root or vault contents to approvers. A change requires one new entry, with no new head or root. If the vault changed while waiting for signatures, rebuild the plan and ask again.

Places where it goes wrong:

1. **Build the new record from the old one** by the table in the format, and change nothing else. Then check your own entry with your own reader before sending it.
2. **A new root means sealing everything again:** items with new data keys, files with new IDs and keys, the trash, and every page of every log. Keep the signed pages unchanged. Lockers with an extra lock stay as they are, but mark them as exposed if any device was left out.
3. **Never keep a device by default.** Show the list, with the last activity of each, and ask.
4. **Only then swap.** Show and check the new kit and keys first.
5. **A plan names one exact record.** If someone saves in between, start again with a new plan. Never reuse a signature.

## Step 2: several devices on one vault

This is one feature with three uses: a person's second computer, a family and a team. It extends the `app` request in [client.md](client.md). All devices get the same `storage` folder and each has its own `state`, `password` and `deviceSecret`.

| Step | What to do |
|---|---|
| `join` | On a device without a vault: make its keys under `name`. Answer `message` for the other device. |
| `add-device` | On a device with the vault: take that `message` and the owner's `keys`, as `create` showed them. Answer the next `message`. With `"reader": true` the new device can only read. |
| `continue` | On either one: take a `message` and answer the next one. Answer `"done": true` when this device has finished. The app may be restarted between two messages. |
| `devices` | Answer `devices` with the names of all that can save |
| `remove-device` | Shut out the device `name` by changing the root. Takes `keys`. Answers the new `halves` and `keys` like `create`. `finish` comes next, and nothing may change in storage before it. |
| `delete`, `restore-item` | Move the item `name` to the trash, or take it back |
| `edit` with `pause` | Open the item for editing, write an empty file named `pause` + `.ready`, wait until `pause` + `.go` exists, and only then save. Another device may have changed the vault meanwhile. |

If someone else changed or deleted the item while it was open, answer `"ok": false` and `"conflict": true`, leave storage as it is, and show both versions. If something else changed, apply this change again on top and save.

Apply the same check to [offline drafts](client.md#working-offline) on every retry. Compare the original book entry by item ID, including its name and link. A pending move to the trash must stop if another device changed that item. Keep the conflict visible across restarts.

```sh
node scripts/test-team.mjs -- <your program>
```

The messages stand for what the two devices really exchange. **The pairing secret goes only by camera or a trusted cable,** never over the network or through the server. The new device signs the plan that adds it, so it takes more than one message. Show the name of the new device to the owner before anyone approves.

### Members who can only read

For a screen in the hall, an auditor, or someone who should see passwords and change none. Read "Read-only members" in section 10 of the format. The tester adds one, checks that it sees every change and saves none, changes the root around it, and shuts it out.

- **Two locks.** The history refuses a save by a reader, and the storage login should refuse it too. Give a reader a login with `"read": true`, as in [server.md](server.md). In a shared folder, give read access only. Without the second lock a reader can still damage the storage.
- Its screen shows no button that saves, and answers `"saving": false`.
- It has the root. **It can read everything in this vault and copy it.** If it should see only some items, use a second vault.
- What it opens isn't in the activity log, because it can't write one. Say so.
- Changing a reader to a member who can save is `enroll`, with both approvals. The other way is `add-reader`.
- After a recovery there are no readers. Add them again.

### Several stores

A vault can keep its boxes in several places at once, such as a server, S3 and a folder. Read "Several stores" and "Places" in section 12 of the format. The register stays in one place.

| Step | What to do |
|---|---|
| `add-store` | `folder`, `copies`, `keys`. List the place, copy every box there, read them back, and only then change the storage. The folder's path is the address. |
| `set-copies` | `copies`, `keys` |
| `remove-store` | `folder`, `keys`. The stores that stay must have everything first. |
| `check-stores` | Ask every store for every box and repair what is missing or damaged. Answer `repaired` and `lost` as numbers and `unreachable` as a list of addresses. |

- A save that some store missed, although enough others took it, answers `behind` with the addresses. Send those boxes later.
- Another device gets no hint from the tester. It must find the new store in the vault itself.
- **An app that knows only one store must refuse to save when the vault asks for more copies.** Read the number in every version of the vault. The tester can't check this, so write your own test.
- Use one `box-put` and `box-get` connector for each kind of service, and test each with `test-backend.mjs`. The logic for several stores sits above them, once.
- Each device needs its own login for each store. Never send one to an address it wasn't made for.
- Show the owner every store with its last good check, and which one is behind. Say that two stores in one account fail together.

If the app has only one store, answer `"unsupported": true` with `"ok": false` for these steps.

### For a team or family

- A shared vault has its **own** root and kit. Never invite someone into a personal vault, and never copy its keys. The app should hold several vaults side by side and always show which one is open.
- Before someone joins, say on screen that everyone in it can read and change everything, and what the activity log shows about them.
- When someone leaves, use `remove-device` for all their devices at once, then list the passwords they could open so that the team can change them.
- Give the owner and the membership key to two people. Set up freezing, with those keys away from the devices.
- Decide who keeps the kit. If nobody does, the vault is lost with the last device.
- Send single items to outsiders with [sharing](features.md#sharing-with-people), not by adding them.
- If the app has sharing with people, set field 6 of each device to its person, show people first and their devices below, and list the shared vault in field 6 of each member's own sharing box. The testers don't check these two yet.
