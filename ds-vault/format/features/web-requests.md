# Web requests

Apply the [service session and host checks](../protocols/services.md#what-the-host-checks) and [permission rules](../features/permissions.md) before these operations.

An AI agent often needs an API key only to send it along with a request. With `call` it never gets the key. It says which request it wants, and the host adds the key, sends the request itself and gives back the answer.

A rule in the [control box](../core/objects.md#control-box) for one item and one application says what may be sent. **The owner writes it.** The host adds nothing to a request that no rule covers.

**Requests** (field 3) are 1 to 64 rows of `[method, host, path, way]`:

- The method is `GET`, `HEAD`, `POST`, `PUT`, `PATCH` or `DELETE`.
- The host must be a destination of the item, letter for letter. The port is always 443.
- A path that ends with `/` covers everything below it. Any other path covers itself only.
- Way 1 sends at once. Way 2 needs a yes from a person for each request.
- **If several rows cover a request and one has way 2, way 2 counts.** A row with way 2 also covers its path in other capitals and with a `/` at the end. It's still safer to list what may be sent at once than to list the exceptions.

**Where the secret goes** (field 4). Labels name values of the item with state 2.

| Value | Header |
|---|---|
| `[1, label, header, before]` | That header, with the text `before` in front of the secret, such as `authorization` and `Bearer ` |
| `[2, user label, password label]` | `authorization: Basic` with both in base64, as in [RFC 7617](https://www.rfc-editor.org/rfc/rfc7617) |

The secret is a value of type 1 or 5 with 8 to 4,096 bytes, all visible ASCII (0x21 to 0x7E). `before` and a user name are ASCII from 0x20 to 0x7E, and a user name has no colon. A secret never goes into the address or the body. An API that signs requests, such as that of AWS, needs a [temporary login](secrets.md#temporary-logins) instead.

**Headers.** The service may set `accept`, `accept-language`, `content-type`, `idempotency-key`, `if-match`, `if-none-match`, `range` and the names in field 5. Names are lower case, sorted, and appear once. Values are ASCII from 0x20 to 0x7E. Together they have at most 4,096 bytes. The header with the secret, and these, are never allowed, also not in field 5: `authorization`, `proxy-authorization`, `cookie`, `host`, `content-length`, `transfer-encoding`, `connection`, `upgrade`, `te`, `trailer`, `expect`, `forwarded`, `accept-encoding`, `user-agent`, every name that begins with `x-forwarded-`, and `x-http-method`, `x-http-method-override` and `x-method-override`.

A header that breaks these rules is `invalid`. A header name that only the rule could allow, and doesn't, is `denied`.

**The address** is `https://`, the host, a path and possibly a `?` with a query, at most 2,048 characters in all. Answer `invalid` to anything else, before looking at a rule:

- Path and query use letters, digits, `-._~!$&'()*+,;=:@/`, a `?` in the query, and `%` with two hex digits.
- No user name, port, `#`, `//` in the path, or path segment that is `.` or `..`, also when a `;` follows it.
- In the path, no `%` form of a letter, digit, `-`, `.`, `_`, `~`, `/`, `\`, `%` or a control character. Otherwise one path could be written in two ways, and a rule would see only one.

The body has at most 40,000 bytes. `GET` and `HEAD` have none.

**To send it:**

1. Check the address, the headers and the rule. Then check the permission with action 13. If way 2 counts, or the permission has field 10, there must be a one-use approval for exactly this request. Without one, answer `ask`.
2. Count the use, or spend the approval in a save.
3. Open a new TLS connection to that host and check its certificate. If that fails, nothing was sent, so answer `later`. Send the bytes that were checked, the secret, `accept-encoding: identity` and a fixed `user-agent`.
4. **Never follow a redirect.** Give it back as the answer. The service can ask for the new address, if a rule covers it.
5. **Never send it again by itself.** Without a full answer in 60 seconds, or after 10,000,000 bytes of it, answer `unclear`, and the service must look before it repeats anything. An approval that was spent stays spent.

**Take the secret out of the answer.** Some websites repeat what they were sent, for example in an error. Before anything else happens with the answer, replace each of these in its headers and body with `[removed]`, and count them in `removed`:

- the secret, and the whole value of the header that carried it
- both in hex, in either case
- both in base64 and base64url, at each of the three positions in a longer text. Leave out the first and last characters that also depend on the bytes beside it.

**In each of these, any character may also be written another way:** as `%` with two hex digits, with a `\` in front if it isn't a letter or digit, as `\u` with four hex digits, or as an HTML number or name such as `&#47;`, `&#x2F;` and `&amp;`. Many websites write `/` in JSON as `\/`. Take the longest match first.

Then look once more. If something is still found, send no headers and no body. If the website used a `content-encoding` in spite of the request, send no body either. Where the body is left out, set `cut`. **Shorten the answer only afterwards,** to 40,000 bytes of body with `cut` set, and 8,192 bytes of headers. Drop `set-cookie`. Never write the answer to a log.

**What this doesn't do.** It finds plain copies of a secret, not one that a website changed on purpose. It also can't judge what a permitted request does: a service that may delete things can delete the wrong one. List few requests, use a key with few rights, and use way 2 for anything that costs money or can't be undone. Some websites accept another method inside a query or body. Check that before you allow `POST` there.

[Format index](../README.md)
