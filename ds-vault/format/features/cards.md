# Cards, addresses and documents

Kinds 6, 7 and 8 use **standard fields**, so that every app understands them. A standard field is a value of type 8 and state 2. Its label comes from this table, and its value is text in UTF-8 of 1 to 1,024 bytes. Each label appears at most once, and none is required.

| Kind | Labels |
|---|---|
| 6 card | `number`, `fullName`, `cardType`, `verificationNumber`, `pin`, `expiryDate`, `validFrom` |
| 7 address | `fullName`, `organization`, `streetAddress`, `postalCode`, `city`, `territory`, `country`, `tel`, `email` |
| 8 identity document | `documentType`, `documentNumber`, `identificationNumber`, `fullName`, `birthDate`, `birthPlace`, `nationality`, `sex`, `issuingCountry`, `territory`, `issuingAuthority`, `licenseClass`, `issueDate`, `expiryDate` |

- `number` is 8 to 19 digits, `verificationNumber` is 3 or 4 digits and `pin` is 4 to 12 digits, all without spaces.
- On a card, `expiryDate` and `validFrom` are `YYYY-MM`. Every other date is `YYYY-MM-DD`.
- `country` and `issuingCountry` are two capital letters from ISO 3166-1. Only `streetAddress` may have several lines, separated by a line feed. No other control characters are allowed.
- `documentType` is `passport`, `drivers-license` or `other`.

Most names come from the FIDO Alliance's exchange format. There, the numbers of a passport and a licence are `passportNumber` and `licenseNumber`, and both become `documentNumber` here. A licence's `country` becomes `issuingCountry`.

These items may hold other values too, of types 1 to 5 and with any label. No other kind may hold a value of type 8. The destination list is usually empty. If it isn't, the app offers the item only on those websites.

**A PIN is only for the person's own eyes.** An app never fills it in or gives it to a helper. A card number that fails its check digit deserves a warning, not a refusal.

[Format index](../README.md)
