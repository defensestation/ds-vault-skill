# Build a server

Read section 12 of the format, "Hosted service" first. The server stores sealed boxes and one 64-byte value for each vault, behind one login per device. **It never gets a key, and there's no secret in it that would open a vault.** Whoever runs it still sees sizes, times and network addresses.

Start with [examples/server.py](../examples/server.py). It uses Python's standard library. It's an example for one computer. Python's own documentation says that its web server isn't meant for production, so use a maintained web framework and a real database for anything that others rely on.

```sh
node scripts/test-server.mjs -- python3 examples/server.py
node scripts/test-server.mjs -- <your program>
```

## The adapter

The tester starts the program, talks HTTP to it, kills it and starts it again. The program reads one JSON object per line from standard input and answers each on standard output:

| Line | Meaning | Answer |
|---|---|---|
| `state`, `port` | Start on `127.0.0.1` with all data under this folder | `{"ready": true}` once it accepts connections |
| `login`: `token`, `register`, and `read` | Let this token use this vault. With `"read": true` it can fetch and change nothing: answer 403 to every `PUT` and `DELETE`. A server without such logins must refuse the field, never ignore it. | `{"ok": true}` |
| `revoke`: token | End it at once | `{"ok": true}` |

Logins must last over a restart. `state` may point at a test database instead of holding the data, but everything must still be there after the program is killed.

## Operator recovery in the example

Deletion hides a box immediately. The example stores the deletion time with the encrypted bytes and keeps them for at least 30 days, including after restart. During that window the operator can send `{"restore":{"register":"<64 hex>","address":"<96 hex>"}}` over the private control input. A successful restore answers `{"ok":true}`. An expired, absent or already live box returns `{"ok":false}`. No HTTP route accepts that command. Protect the control channel and disclose retention in the service terms.

A repeat deletion leaves the original deadline in place. An upload with the correct digest can also make a deleted box live again. Expired parcels disappear from listing and direct reads at 30 days. The example reclaims expired rows on startup and hourly while running. This is logical deletion. Database pages, logs and backups have their own retention requirements.

## Build it in this order

1. **Logins.** 32 random bytes per device, shown once. Store only the digest. Check it before reading a body.
2. **Boxes.** Compute the digest of what arrived and compare it with the address. Store under the vault, never in one shared pool. A shared pool would tell one customer that another has the same box.
3. **Register.** One statement that compares and replaces, such as `UPDATE ... WHERE register = ? AND slot = ?`, and a look at the number of rows changed. Reading first and writing later loses saves.
4. **On disk before the answer.** Turn on full synchronisation in the database. A copy on a second machine should also have it before you answer, or you must say that a failure can lose the last saves.
5. **The same answer for "not yours" and "not there".** When you refuse a large body early, take in the rest for a few seconds before you close. Otherwise the client may see a broken connection in place of the answer.
6. **Run the tester,** then two real clients against it at once, with `test-team.mjs` if the app can use it.

## Before real people use it

The tester can't check these. Go through them one by one with the person and report each.

- **TLS** at the proxy, with HTTP turned off. Limit requests per login and per address, and the storage per vault.
- **How a login is made and lost.** The device gets its token over a page that needs the account's own sign-in, best with a passkey. Losing the account must never open the vault, and it doesn't, because the server has no key.
- **Logs.** No tokens, no `Authorization` headers, no bodies. Keep addresses and times only as long as you need them.
- **Backups.** Take one snapshot of everything, or copy registers first and boxes after. Clients store boxes before they swap, so a register copied first never names a box that the backup lacks, unless a clean-up ran in between. Restore into an empty place and open a made-up vault from it. **An old backup looks like an attack:** devices see a rollback and stop saving. Tell the owner, let a device with the newest version send its boxes again, and never make a register "newer" by hand.
- **Deleting an account.** Say what is deleted, when, and what remains in backups.
- **Damaged and deleted boxes.** If a stored box no longer fits its address, let a new upload replace it. Keep deleted boxes for at least 30 days, since a stolen login can delete them too.
- **Clean-up.** Never delete a box because it looks unused. Only a client can know. Offer storage limits and let clients clean up.
- **Leaving.** Offer all boxes and the register as one download in the folder layout. The owner can put it anywhere else.
- **Updates and staff.** Say who can change the running program. They can refuse service or show an old copy, and clients notice an old copy only through history or a mirror.

## Drops

A drop lets one person leave a sealed parcel for another, for [sharing with people](features.md#sharing-with-people). See "Drops" in section 9 of the format. It's optional: a server without it answers 404, and the tester says "not tested".

- Three kinds of request, two kinds of login: the owner makes, lists, reads and empties a drop. A **drop token** only leaves a parcel. It must never open a box, a register or even the list.
- Look up the drop token only for `PUT /drops/<drop>/<digest>`, and give the same 401 whether the token is wrong or the drop doesn't exist.
- Check size and digest, a limit for each drop, and remove parcels after 30 days. Do this on a schedule too, not only when a parcel arrives.
- Limit requests for each token and address. Anyone with a card can fill a drop, so let the owner remove one drop and keep the others.
- Don't keep a log of who left what. You see the time, the size and the network address, and you should say so.

## Mirrors

A mirror is the same server run by **someone else**. After each save, the client writes the new tip there too. When reading, it compares: `compare` with `main` and `mirrors` answers `{"ok": true}`, or refuses if a mirror is ahead or shows another version. If the mirror can't be reached, save anyway and say so. Two servers of one company, in one account, aren't independent.

## Witnesses

A group of independent parties signs one tip for each slot. A client accepts it only with enough valid signatures.

| Request | Given | Answer |
|---|---|---|
| `vote` | `state` folder, `member` (its keys), `group`, `slot`, `tip` | `signingKey`, `signature` |
| `certificate` | `certificate`, `group` (register ID) | `slot`, `tip` |

Store the vote on disk before answering, and never sign a second tip for the same slot, even if two requests arrive together. Which tip to vote on comes from an established agreement protocol, such as Raft. **Don't write your own.** Most people don't need witnesses. A mirror is simpler.

## Hiding activity

A relay publishes one package of fixed size at fixed times, so storage can't see who sent something or whether anyone did.

| Request | Given | Answer |
|---|---|---|
| `round-send` | `group`, `slotSize`, `slots`, `members`, `round`, `channelKey`, `memberKey`, `messages` | `contribution` |
| `round-mix` | The same numbers, `memberKeys`, `contributions` (`null` if missing), `relay` (its keys) | `publication` |
| `round-read` | The same numbers, `publication`, `relayKey`, `channelKeys` | `messages` |

- It carries deliveries, not whole saves, so it doesn't hide ordinary use of a vault. Say this plainly.
- Members send at the set time whether or not there's something to say, and never try again early. The tester can't see the timing. Record a day of it and look.
- The relay sees who connects. Run it apart from the storage.

```sh
node scripts/test-features.mjs --group witnesses,hiding -- <your program>
```
