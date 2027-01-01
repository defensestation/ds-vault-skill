# Review a client or backend

Change nothing. Read the code, run the tests, and write a report. Use made-up data.

## Steps

1. Say what the software claims to do and which sections of the format apply.
2. Run the matching tester. If there's no adapter, ask before adding one, and keep it in a separate folder.
3. Work through the lists below. For each finding, follow the actual path through the code. Don't report a guess as a fact.
4. Prove serious findings with a small made-up example where you can.

## Look for: any client

- A secret that reaches a log, error, crash report, analytics, web request, clipboard, temporary file or command argument
- Missing [runtime evidence](../format/core/runtime.md#evidence-for-each-build). Verify the tested artifact and independent capability assessment. Inspect actual OS boundaries, failure paths, memory and dump protection, hardware use and library timing guarantees. Reject a passing report with unverified evidence.
- Plaintext secrets between uses, including in memory caches, settled promises and callback closures. Check [cache encryption](../format/features/secrets.md#protecting-cached-values), expiry, failed login, close, error paths and temporary copies. Distinguish the cache from keys and plaintext in use.
- Homemade cryptography, a missing algorithm, or acceptance of ML-KEM or X25519 alone
- A fixed or repeated salt. `conformance/fixtures/generate.go` uses fixed ones so that its output can be repeated. **Real writers must not copy that.**
- A check that is skipped, only warns, or can be turned off
- Items opened before the history, signatures and digests were checked
- Rollback: the last accepted tip isn't stored, is stored late, or can be reset by reinstalling without a warning
- Approvals: wrong purpose, a missing signer, one key counted twice, or extra approvals ignored
- After a device is shut out: lockers with an extra lock aren't marked, or take new saves
- After a trusted person or kit is replaced: the root isn't changed and nobody is told
- Freezing a vault that has no keys to unfreeze it
- Network access in the part that holds the root
- Updates and dependencies that nobody checks

## Look for: the app over time

- The lock timer restarted by something the person didn't do, such as a refresh, a sync or a status check
- A recovery half, approval key or recovery key that the screen never shows, or that setup never checks
- Unlocking that fails when the cache is lost although storage has everything
- A rollback judged by the slot, which isn't signed, so that one false answer stops saving for good
- A limit that a busy day can reach, such as a full activity page, and what happens then
- Fingerprint or security-key verification left off by default on supported devices, a prompt that doesn't control use of the device secret, or a cancelled check that still lets someone in
- A passwordless root box created by default or without explaining that it lets this device open the vault without the password
- Software storage selected without consent or after a hardware failure, a software secret copied to backups or shared with another device, or passwordless unlock using that secret
- A draft exposed while locked, lost with the cache, reported as synced before confirmation, or applied over a newer edit or deletion
- A copied password that reaches the person's other devices
- An app that can't restore a vault
- Restoring that starts at entry 1 only, accepts keys that the record doesn't name, drops what it can't read, or changes storage before the new sheets were checked
- Recovery that lets the owner or trustees skip a missing box, checks only the new vault, or claims to have verified hidden contents behind a closed extra lock
- A vault that asks for two copies, saved by an app that writes one
- A store's address that changes under the same ID, or a login sent to a new address
- A store that doesn't answer reported as lost data
- A save that storage took while the app reports a failure, because it locked, stopped or lost the connection in between. Look for openings logged twice too.
- An older build that is still installed or started, or a browser connection that names it

## Look for: several devices and teams

- A device kept or added without the owner seeing its name
- The pairing secret sent over the network or through the server, or a short number compared in its place
- Removing a device without changing the root, and saying that it can't read any more
- An old root, kit or data key still in use after a change of root
- Someone else's change to the same item overwritten without a word, or a deleted item that comes back
- A person added without comparing their code, a "skip" button, or a letter shown before its sender was checked
- An update applied quietly although the website changed or the person had edited the item
- A device shut out without a new sharing identity
- A drop token that can read or list anything
- A letter sent before its save counted, or a new letter made for each retry
- A reader whose storage login can write, or a screen that says a reader can't copy what it sees
- A personal vault shared with others, or a person who joins without being told what everyone can see
- Approver keys kept together on a device that saves

## Look for: a host for services

- The host on the same machine or account as the services, or its root in a file that they can read
- An answer that tells a service which items exist, or why it was refused
- A claim that only designated people can approve a service request when any vault writer can answer it. Check all host and provider paths, including direct credential access.
- An approval spent after the act, or an hourly limit that a restart resets
- A private key that leaves the host
- A new password set at the provider before it was saved, or a second new one after a crash
- A permission renewed with anything but its revision changed
- A temporary login that only the host's memory knows about, or a role that the service can choose
- Text from a service inside a command to a database
- A service code in the source, an environment variable or a log
- A web request library that follows redirects, tries again, uses a proxy or skips the certificate
- The login taken out of an answer after it was shortened, or only in one written form
- A web request or login repeated after a lost answer

## Look for: AI agents

- Any tool, log or error that gives the agent a password, a data key or the connection key
- The host or its files within reach of the agent's shell
- The request changed between the yes and the sending, or one yes used twice
- A question that shows the program's reason but not the whole request, or that hides part of the address
- An "always allow" button beside the question
- A rule for a whole website where one path would do, or that lets the agent make or see keys there

## Look for: features around a vault

- A serial, nonce or approval number that can be used twice, also by two devices at once
- An action done before its approval was spent, or done again after a lost answer
- A permission that survives an edit of the item, a new build or a change of devices
- An application that names itself, with nothing measured
- An agent that can approve, or text it read that counts as an approval
- A locker or wrapping key sent in place of one item's data key
- A trusted person's app that skips the wait, the notice or the question
- The seed of a one-time code shown, copied or sent, or a code filled on another site
- A witness that answers before its vote is on disk

## Look for: saving

- A salt or key taken from the test data, a counter or a general random function
- The register swapped before every box was stored and read back
- A refused swap that is retried with the old boxes, or that overwrites someone else's change
- Unknown fields with keys of 64 and above dropped
- An old password lost without the person knowing
- Part of a damaged file given out, a file opened by itself, or two files with one key

## Look for: a browser extension and the app behind it

- The page's address taken from the page, a message field or a content script
- A request that starts without the person's click, or an approval shown inside a web page
- An answer that shows whether a site has a saved login
- Filling after the page has changed, in another site's frame, or in a hidden field
- Logins in extension storage, logs or messages to other extensions
- A connection key that content scripts can read
- A port on the computer that a web page can reach
- Wide permissions, or code loaded from the internet

## Look for: any backend

- Compare and write done as two steps
- A missing register that gets recreated
- A swap sent again after a lost reply, without reading first
- Network errors reported as refusals
- Any key, password or readable name sent to the service
- Public access, or one login shared by every device
- Test results from a copy of the service and not the real one

## Look for: a server

- Tokens stored or logged as they are, in a web address, or shared by two devices
- An answer that shows that another vault, box or register exists
- One pool of boxes for all customers
- An answer sent before the data is on disk
- Boxes deleted because they look unused
- A backup that was never restored, or registers changed by hand
- A page or support tool that can open a vault. None should exist.

## Look for: cheating the tests

- Code that recognises the test values or their digests
- Official releases accepted without verifying the selected publisher signature, local review requirements, exact release ID and pinned contents. Check that a failed verification stops installation.
- Edited testers, checksums or test data. The tester reports this, but compare with a fresh copy of the release.
- An adapter that does checks or repairs which the product itself doesn't do, or that leaves out the product's own timers and refreshes

## Report

Put the most serious first. For each finding give the place in the code, what goes wrong, how someone would cause it, and the smallest fix. Then list what you didn't check. Never write that the software is secure or approved. If a finding concerns the format itself, suggest reporting it privately, as described in `SECURITY.md` in the release.
