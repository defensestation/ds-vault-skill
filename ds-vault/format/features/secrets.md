# Passwords and other secrets: `get`

Apply the [service session and host checks](../protocols/services.md#what-the-host-checks) and [permission rules](../features/permissions.md) before these operations.

- Send only values with state 2 (current) and type 1, 2, 4 or 5. **Never send a key of type 6 or 7 or a one-time code key.** Never send anything from an item with a rule for [temporary logins](#temporary-logins), because it holds the login that makes the others. Never answer `get` from an application that has a rule for [web requests](web-requests.md#web-requests) with this item. If nothing is left, answer `denied`.
- `revision` is the item's security revision. For `get`, the host returns `fresh` in whole seconds, **60 by default**. Only the owner can configure a different lifetime on the host, from 1 through 3,600 seconds. Reject invalid settings. The service cannot choose the lifetime in a request.
- Measure from receipt of the host reply. At the deadline, discard the cached entry and fetch again on demand. A hit at 59 seconds still expires at 60 seconds under the default. Never retain values longer than an hour, even if the reply advertises more. If `fresh` is missing or invalid, skip caching. After a failed login discard the entry and ask again once.
- This setting is independent of [register freshness](../protocols/services.md#register-freshness) and [temporary login expiry](#temporary-logins). Revoking a permission or shortening the setting cannot recall a value already returned.
- The service keeps retrieved values in memory only. It never logs them or puts them in environment variables that other programs can read.

## Protecting cached values

Apply the [runtime protections](../core/runtime.md) to the service and host. A service that keeps a secret between uses must keep it encrypted, including in RAM. Use authenticated encryption from a maintained library with a short-lived cache key independent of the connection and vault keys. Bind each entry to its item and expiry. Isolate caches across hosts and accounts. Reject a failed authentication check. Never fall back to retaining plaintext.

Decrypt only for the operation that needs the value. Limit copies, clear mutable plaintext buffers promptly, and discard the entry and its key on expiry, failed login, lock or explicit client close. Cache hits must not extend `fresh`. Avoid retaining replies in queues, tracing or diagnostic dumps. A client unable to protect cached values should fetch them when needed.

This protects retained values against exposure of the cache alone. A process that uses a password still sees it. A full memory read can expose active plaintext or keys. Cache encryption gives no guarantee against a compromised process or timing and other side channels. Where possible, ask the host to [sign](key-operations.md) or [make the request](web-requests.md) so the caller never receives the underlying secret.

## Changing a secret on a schedule

The control box lists a [rotation](../core/objects.md#control-box) for each item that changes by itself. One host does the work. **A new password is saved before anyone else hears of it**, so no crash can leave the provider with a password that the vault doesn't have.

1. **Save the new value** beside the old one, with state 1 (pending). Never start if there is a pending value already.
2. **Set it at the provider,** logged in with the current value.
3. **Try to log in** with the pending value.
   - It works: go to step 4.
   - It fails and the current value works: do step 2 again **with the same pending value**.
   - Both fail: stop, change nothing and tell the owner. Both values stay in the vault.
   - No clear answer: wait and try again. A lost connection isn't a failed login.
4. **Save the change:** the current value becomes previous, the pending one becomes current, and the next time is set.

After a restart, look for a pending value and go on at step 3.

- **Services keep their access.** The host may renew their standing permissions in the same save, by raising only the revision in each one that was valid until then. It may do so only in steps 1 and 4, for an item with a rotation, when nothing else in the item changes. Everything else about [ending a permission](permissions.md#using-a-permission) stays, and one-use approvals are never renewed.
- Until step 4, `get` returns the current value, and a provider with room for two passwords should accept both. With only one, a service can fail between steps 2 and 4, and asks again.
- **A signing key** has no provider. Step 2 is to publish the new public key and wait until everyone who checks signatures has it.
- **A wrapping key** needs no waiting. The old value stays as previous, so old data still opens.
- Keep the last previous password only. Keep every previous key of type 6 and 7.
- If someone may have copied a secret, don't wait for the schedule. Start at once, and end the permission of the service that lost it.

## Temporary logins

A service that needs a database or a cloud account can get a login of its own that ends after minutes or hours. If it leaks, it is soon worth nothing, and the provider's log shows which login did what.

An item holds the **admin login**, with which the host makes the others. A rule in the [control box](../core/objects.md#control-box) says for one item and one application: the role, for how long, how many at once, and who ends them. The role is the provider's own name for a set of rights, such as a database role or a cloud role. **The owner writes it. Nothing that a service sends ever reaches the provider.**

The name of a login that the host ends carries the time:

```
tag  = the first 5 bytes of HASH("login", vault ID ‖ item ID ‖ app ID)
name = "v_" ‖ hex(tag) ‖ "_" ‖ hex(end, 4 bytes) ‖ "_" ‖ hex(5 random bytes)
```

`end` is the current minute plus the minutes in the rule. Hex is lower case, so a name has 32 characters. **Nothing about a single login is saved in the vault.** Any host with the admin login can see at the provider what has to go, also after a crash or on a new machine.

**To make one** (`login`):

1. Check the permission with action 12, and that there is a rule with room. If the host ends the logins, ask the provider for the names with this tag whose time hasn't passed, and answer `later` if there are as many as the rule allows. If the provider ends them, count the ones made here.
2. Count the use, or spend the one-use approval in a save.
3. Make the login with a new name, 32 random bytes as password in base64url, and the role of the rule. Set the same end at the provider too, if it can do that.
4. Answer with the values. `fresh` is the number of seconds until the end. If the provider gave no clear answer, try to delete that name and answer `later`. Never try the same name twice.

**If the provider ends them,** such as AWS with a role that is taken for a time, ask for exactly the minutes in the rule. The answer has the values that it returned, and `name` is empty. Such a login can't be ended early, so keep the time short.

**To end them,** the host asks each provider for its names every minute and after each start. It deletes a name of this form if:

- its time has passed, whatever the tag is, or
- the tag belongs to a rule whose application isn't at phase 3, or whose most at once is 0.

Any other name stays. A login deleted at the provider must also lose its open connections. Without an answer, try again the next minute. A host that can't reach the register still deletes what has passed.

- `end` gives a login back early. The host deletes it only if the tag is the one of this service and item.
- **To end all logins of a rule at once,** set its most at once to 0 or suspend the application. Remove the rule, or delete the item, only when the provider lists none. A host doesn't look at a provider that no rule names.
- **Give the admin login as little as possible:** only the right to make, list and delete logins with these roles. Change it [on a schedule](#changing-a-secret-on-a-schedule).
- One host never goes above the number in a rule. Two hosts that ask at the same moment can.
- DynamoDB and other stores with automatic deletion can remove old *data* late. Never count on that to end a login.

[Format index](../README.md)
