# Features

Choose the operations the application provides. These pages define their behavior. The [shared item layout](../core/objects.md#item), [history](../core/history.md) and [safe editing rules](../core/README.md#before-writing) still apply. Choosing a feature requires no change to the vault and loads no executable code.

| To build | Read |
|---|---|
| A password manager | [Logins](logins.md), [one-time codes](one-time-codes.md), [passkeys](passkeys.md), [cards, addresses and documents](cards.md) |
| An interactive client | [Files](files.md), [offline drafts and conflicts](offline.md) |
| A secrets host | [Permissions](permissions.md), [secret retrieval, rotation and temporary logins](secrets.md) |
| A key service | [Permissions](permissions.md), [signatures and data keys](key-operations.md) |
| A host making calls on behalf of an agent | [Permissions](permissions.md), [web requests](web-requests.md), [approval requests](../protocols/approvals.md) |

Use the matching [protocol](../protocols/README.md) when another program asks for an operation. A host must reject requests it cannot perform or authorize.

[Format index](../README.md)
