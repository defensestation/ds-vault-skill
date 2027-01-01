# Using a permission

A **host** is a client that acts for applications, such as a build server or an AI agent. It holds the root, so it belongs to the owner. [Connecting a service](../protocols/services.md) defines how an application asks it. An application never gets the root or a list of items. For each request, the host checks all of this against the newest accepted version of the vault:

1. The application is listed with phase 3, and its measured digest equals the one listed. The host measures it. An application can't vouch for itself.
2. The item exists, isn't in the trash and isn't a passkey.
3. A permission names exactly this application, item and action, and the time is before its expiry.
4. The security revision equals the item's, the activation equals the application's, and the epoch equals the one in the owner record. **Any security edit, new activation or change to the vault's devices or keys therefore ends the permission.** The one exception is a [change on a schedule](secrets.md#changing-a-secret-on-a-schedule).
5. For direct use of a standing permission, the action is 1 to 6, 12 or 13, and field 10 is absent. A permission with field 10 allows [asking for a one-use approval](../protocols/approvals.md) instead. The [public key lookup](../protocols/services.md#what-the-host-checks) exception does not authorize a signature. If `uses per hour` is set, fewer uses than that were recorded in the last 60 minutes.
6. For a one-use approval, the number, nonce and digest match too. The digest is that of the exact bytes to sign, or of the exact request for any other action.

**Spend first, then act.** For a one-use approval, make a save that removes it and adds a receipt with outcome 1. Act only after that save counts. Afterwards change the outcome to 2 if the provider confirmed, 3 if it said that it failed, or 4 if no answer came. Outcome 4 can still become 2 or 3 later. Outcomes 2 and 3 are final. **Never act twice on one approval**, also after a crash or a lost answer. Ask for a new one.

An approval takes the next number from control field 9 and raises it by one. For a saved question, use its random ask ID as the nonce. Otherwise generate a fresh random nonce. A number is never used again. A person approves on a device that shows the application, the item, the action and what the digest stands for.

An application changes its phase only in these ways: 1 to 2, 2 to 3, 3 to 4, 4 to 2, and any phase to 5, which is final. A suspended application therefore needs a new approval before it runs again. Each step to phase 3 raises the activation by one. A new measurement starts again at phase 1 and ends all its permissions, unused approvals and open requests.

[Format index](../README.md)
