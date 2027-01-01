# Asking a person

Apply the [service session and host checks](../protocols/services.md#what-the-host-checks) and [permission rules](../features/permissions.md) before these operations.

A service can ask for one exact request, and a person says yes or no on their own device. This works over any backend, because the question is saved in the vault.

A question requires a current standing permission for the application, item and action. Either that permission has field 10 or the operation is a `call` for which [way 2 applies](../features/web-requests.md). Anything else is `denied`, so an agent can't fill the screen with questions.

**To ask** (`ask`): `request` is the request that would follow, as an object without `approval`. Any request with an action works, except `public`. `why` has at most 200 characters.

1. Check it as if it had come by itself, apart from the yes.
2. Write it as `CBOR [op, item ID, context, wrapped]`, as for the [digest](services.md#what-the-host-checks). For `sign`, the context is the message. It has at most 8,192 bytes. For more, answer `invalid`.
3. If the same application already has an open request with these bytes, answer with its ask ID. If it has 5, has asked 20 times in the last hour, or there are 50 open in all, answer `later`.
4. Save it in field 14 with a random ask ID of 32 bytes and an end, at most 1,440 minutes later. Answer only once the save counts. Requests for an item in a locker with an extra lock are `denied`, because this text would be readable without that lock.

**To answer it,** the person's device reads the request from those bytes, never from a text that the service wrote. It shows the application, the item, what will happen, and for a web request the method, the full address, the headers and the body. `why` comes last, marked as the program's own words, without links. If the device can't show part of the bytes as text, it says so.

- **Yes** is one save. It removes the open request and adds a [one-use approval](../features/permissions.md#using-a-permission) for the same application, item and action, with the ask ID as nonce. Its digest is computed from the bytes: `DIGEST(message)` for `sign`, and `HASH("request", bytes)` for the others. It ends at most 60 minutes later.
- **No** is one save that removes it.
- Log both in the save itself: the action, the item, the application as actor, and outcome 1 for yes or 3 for no.
- Nothing else changes in that save. A request whose time has passed can't be answered. The host removes it with its next save.

**To hear the answer** (`asked`), the service asks every few seconds or later. The state is `waiting` while the request is open, or `approved` together with `number`. It then sends the request again with `approval`, and the ask ID as nonce. Everything else is `no`: refused, too late, used, or never asked by this application.

- **A yes is for these exact bytes and for one use.** Another amount or address needs another question.
- An agent can never answer. Nothing that it reads or writes counts as a yes, and the host has no request for it.
- Answer on another device than the host if you can. Its save names the device that agreed, so the history shows if the host ever agreed by itself.

## Who can answer in a shared vault

**Every member who can save can approve or decline a service request.** Explain this when adding an agent. Answering is an ordinary save by a [live writer](../core/history.md#plans-and-approvals). A read-only member cannot answer. Holding an administrative approval key alone grants no write access. A host that can save can also approve. The history identifies the signing device and cannot prove who was at the keyboard.

For example, if ten developers can save in a team vault, any of them can approve a deployment request there. Hiding the approval button from eight developers in one app leaves their authority unchanged in other clients.

If only two managers should control deployment, keep the deployment credential in a separate vault accessible only to those trusted with it, including any host that handles it. A customer can also require a manager's authorization at every trusted execution point. That policy can block an operation there, but it does not change which saves other clients accept. A person who can use the credential directly can bypass a host-only rule. An external decision cannot replace the vault's required checks or the [one-use approval save](../features/permissions.md#using-a-permission).

[Format index](../README.md)
