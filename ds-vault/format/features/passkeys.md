# Passkeys

A passkey signs in to one website without giving it a password. Each is its own item, so it has its own approvals and history. Its destination list holds exactly its site.

| Key | Field | Type |
|---|---|---|
| 1 | Credential ID | bytes, 16 to 1,023 |
| 2 | Site, called the RP ID in WebAuthn | text, a lowercase ASCII host |
| 3 | User handle, chosen by the site | bytes, 1 to 64 |
| 4 | Private key | bytes, PKCS#8 DER with nothing after it |
| 5 | User name | text |
| 6 | Display name | text |
| 7 | PRF seeds | bytes 64, *opt*: `person verified(32) ‖ only present(32)` |
| 8 | Small website data, `credBlob` | bytes, 1 to 1,024, *opt* |
| 9 | Large website data, `largeBlob` | bytes, 0 to 32,768, *opt* |
| 10 | May confirm payments | `true`, *opt* |

These are the fields of the FIDO Alliance's [Credential Exchange Format](https://fidoalliance.org/specs/cx/cxf-v1.0-ps-errata-20260309.html), so passkeys can move to and from other password managers. Signing follows [WebAuthn Level 3](https://www.w3.org/TR/webauthn-3/).

**Key types.** The private key's own type decides how it signs: P-256 (ES256), Ed25519, RSA (RS256), ML-DSA-44, ML-DSA-65 or ML-DSA-87. Refuse any other type. For a new passkey, use the first type on the site's list that the client supports. The site decides, so most passkeys aren't quantum-safe yet. Show which ones are.

**Only the names and the large website data may change.** A new version of the item must keep fields 1, 2, 3, 4, 7, 8 and 10. Refuse one that doesn't.

**Creating one**

1. Check the site and origin as below, and get the person's approval.
2. Draw a new key and a random 32-byte credential ID. Draw one random 32-byte PRF seed and store it twice, so the output doesn't depend on how the person was checked.
3. **Save the item before answering the site.** If the save fails, end the registration. Otherwise the account could require a key that nobody has.
4. Answer with attestation `none` and an AAGUID of 16 zero bytes, so the site doesn't learn which client was used.

The site may send small website data (field 8) and ask for a passkey that can confirm payments (field 10). Both can be set only now. Store field 10 only if the person was verified, and say in the window that this passkey can confirm payments. Data that is empty or too long isn't stored, and the answer says so.

```
client data = {"type":"webauthn.create","challenge":"<base64url>","origin":"<origin>","crossOrigin":false}
data        = SHA-256(site) ‖ flags(1) ‖ u32(0) ‖ zero(16) ‖ u16(length) ‖ credential ID ‖ public key ‖ extensions
attestation = CBOR {"fmt": "none", "attStmt": {}, "authData": data}, in this order
```

The flags are those of a sign-in, plus 64. The public key is a COSE key in CTAP's canonical CBOR form. If the site sent small data, add 128 to the flags, and the extensions are CBOR `{"credBlob": true}`, or `false` if it wasn't stored. Otherwise there are none.

**Signing in.** The key holder signs, and the private key never leaves it. It builds the signed message itself:

```
client data = {"type":"webauthn.get","challenge":"<base64url>","origin":"<origin>","crossOrigin":false}
message     = SHA-256(site) ‖ flags(1) ‖ u32(0) ‖ SHA-256(client data)
```

- **Site.** The origin must use `https`. Its host must be the stored site, or end with a dot and the stored site. The site must not be a public suffix such as `co.uk`. Related origins aren't supported unless the operating system checks them.
- **Person.** Every sign-in needs an action outside the web page. Set flag 1 for that action. Set flag 4 only if the person was verified for this request.
- **Copies.** Always set flag 8, because the vault can move the key between devices. Set flag 16 once the item is stored somewhere other than this device.
- **Counter.** It is always zero.
- **No ready-made bytes.** Refuse a request to sign a message or hash that a web page or extension prepared. Where the operating system calls the key holder and supplies only the hash of the client data, use that hash, because the system has checked the site.
- **PRF output** is `HMAC-SHA-256(seed, SHA-256("WebAuthn PRF" ‖ 0x00 ‖ input))`, with the seed that matches flag 4. Some sites use it to encrypt data, so losing the seed can lose that data.

**Website data.** Some sites keep data with a passkey. The site reads it as part of an approved sign-in, and never without one.

- **Small data.** If the site asks for it, add 128 to the flags and append CBOR `{"credBlob": data}` to the message before the client data's digest. The data is empty if there is none. The signature covers it.
- **Large data.** The site can read **or** replace it in one sign-in, not both. It isn't part of the signed message. To replace it, the site must name exactly one credential ID. Show in the window that the site wants to store data, and how much.
- **Save first.** Answer "written" only once the save counts. If the data is too large or the save fails, the sign-in still works and the answer is "not written".
- **It isn't secret from the site,** and an app must never run it, open it or act on it. Raise the item's security revision when it changes.

**Confirming a payment.** A bank can ask a person to confirm one payment with a passkey, even on a shop's website. This follows [Secure Payment Confirmation](https://www.w3.org/TR/secure-payment-confirmation/). It needs field 10.

```
client data = {"type":"payment.get","challenge":"<base64url>","origin":"<shop>","crossOrigin":false,"payment":<payment>}
payment     = {"rpId":"<site>","topOrigin":"<shop>","payeeName":"...","payeeOrigin":"https://...",
               "total":{"currency":"CAD","value":"25.00"},"instrument":{"displayName":"...","details":"...","icon":""}}
```

It is JSON without spaces, with the fields in this order. In text, only `"` and `\` are escaped, with a `\`. The rest of the message is made as in a sign-in.

- **Show everything that is signed:** the shop's address, the payee, the amount with its currency, and the account in `instrument`. Take them from the bytes that will be signed, not from a second copy.
- **The person must be verified.** Flag 4 is always set.
- **Payee.** `payeeName` or `payeeOrigin` is required. Leave out the one that is missing, and leave out `details` if there are none. `payeeOrigin` is an `https` origin.
- **Amount.** `value` is digits, with an optional point and more digits: `^[0-9]{1,12}(\.[0-9]{1,8})?$`. `currency` is three capital letters. Refuse a negative amount.
- **Text** has 1 to 256 characters. Refuse control characters and characters that change text direction.
- **No pictures.** Never fetch an icon or logo that the shop names, because fetching tells the shop who is there. `icon` is therefore empty, which tells the bank that no picture was shown. Refuse a request that insists on one.
- **The shop's address may be another site than the passkey's.** That is the purpose. It's safe because the type is `payment.get`: a bank never accepts this message as a sign-in. **Never give out website data with it.**
- **One request, one confirmation.** Record it in the activity log like a sign-in.

**Applications never use passkeys.** No standing permission or one-use approval may name one. A person may share or export a passkey after a fresh approval and a warning, because the other person gets a working copy. The only way to take it back is to remove it at the website.

**Moving between password managers.** Import every field unchanged. Refuse a passkey that uses a signature counter. `credBlob`, `largeBlob` and `payments` become fields 8, 9 and 10. The exchange format carries `largeBlob` compressed, with its size before compression. Unpack it, stop at 32,768 bytes, and check that size. If something doesn't fit these fields, name what would be lost and let the person decide before importing.

**Limits**

- A browser or extension that lies about the site can get one sign-in to the real site. The key stays safe.
- A stolen root exposes passkeys like any other item. Replace each one at its website. For the most important accounts, use a hardware security key or put the passkey in a locker with an extra lock.
- Don't store a passkey here if it helps to unlock this vault or is needed to reach its backup.

[Format index](../README.md)
